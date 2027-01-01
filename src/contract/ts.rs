use super::{
    Routes, Strings, Token, arguments, expr, expression, go, join_path, literal, method, normalize,
    syntax, top_level, valid_method,
};
use anyhow::Result;
use regex::Regex;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    sync::LazyLock,
};

fn constants(tokens: &[Token<'_>]) -> Strings {
    let mut constants = Strings::new();
    for (index, token) in tokens.iter().enumerate() {
        if !matches!(token.text, "const" | "let" | "var") {
            continue;
        }
        let Some(name) = tokens.get(index + 1) else {
            continue;
        };
        let mut assign = index + 2;
        if tokens.get(assign).is_some_and(|token| token.text == ":") {
            assign += 2;
        }
        if tokens.get(assign).is_some_and(|token| token.text == "=")
            && let Some((value, _)) = expr(tokens, assign + 1, tokens.len(), &constants)
        {
            constants.insert(name.text.into(), value);
        }
    }
    constants
}

fn prefix_candidates(tokens: &[Token<'_>], constants: &Strings) -> (Strings, BTreeSet<String>) {
    let mut relative = Strings::new();
    let mut prefixes = BTreeSet::new();
    for (index, token) in tokens.iter().enumerate() {
        if token.text == "slice"
            && index >= 4
            && tokens[index - 1].text == "."
            && path_subject(tokens[index - 2].text, &relative)
            && tokens[index - 3].text == "="
            && tokens.get(index + 1).is_some_and(|token| token.text == "(")
            && let Some(close) = tokens[index + 1].close
            && close >= index + 5
            && tokens[close - 2].text == "."
            && tokens[close - 1].text == "length"
            && let Some(prefix) = expression(tokens, index + 2, close - 2, constants)
            && prefix.starts_with('/')
        {
            relative.insert(tokens[index - 4].text.into(), prefix.clone());
            prefixes.insert(prefix);
        }
        if token.text == "path"
            && tokens.get(index + 1).is_some_and(|token| token.text == ":")
            && let Some(window) = tokens.get(index + 2..index + 7)
            && window[1].text == "+"
            && window[3].text == "."
            && window[4].text == "path"
            && let Some(prefix) = literal(window[0].text)
                .or_else(|| constants.get(window[0].text).map(String::as_str))
            && prefix.starts_with('/')
        {
            prefixes.insert(prefix.into());
        }
    }
    for window in tokens.windows(6) {
        if window[0].text == "path"
            && window[1].text == ":"
            && let Some(template) =
                literal(window[2].text).filter(|_| window[2].text.starts_with('`'))
            && let Some(prefix) = template.strip_suffix("${path}")
            && prefix.starts_with('/')
        {
            prefixes.insert(prefix.into());
        }
        if [
            window[0].text,
            window[1].text,
            window[3].text,
            window[5].text,
        ] == ["replace", "(", ",", ")"]
            && let (Some(from), Some(to)) = (literal(window[2].text), literal(window[4].text))
            && from == " /"
            && to.starts_with(" /")
            && to.ends_with('/')
        {
            prefixes.insert(to.trim().into());
        }
    }
    (relative, prefixes)
}

fn declared_prefix(constants: &Strings) -> Option<&str> {
    let prefixes = constants
        .iter()
        .filter(|(name, value)| {
            let name = name.to_ascii_lowercase();
            name.contains("prefix") && value.starts_with('/')
        })
        .map(|(_, value)| value.as_str())
        .collect::<BTreeSet<_>>();
    (prefixes.len() == 1).then(|| *prefixes.first().unwrap())
}

fn path_subject(name: &str, relative: &Strings) -> bool {
    matches!(name, "path" | "pathname" | "Path") || relative.contains_key(name)
}

fn subject_prefix<'a>(
    subject: &str,
    relative: &'a Strings,
    prefix: Option<&'a str>,
) -> Option<&'a str> {
    relative
        .get(subject)
        .map(String::as_str)
        .or_else(|| (subject == "path").then_some(prefix).flatten())
}

fn ts_path(path: &str, prefix: Option<&str>) -> Option<String> {
    if path.is_empty() || path.contains(char::is_whitespace) {
        return None;
    }
    if let Some(prefix) = prefix {
        if super::valid_method(path) {
            return None;
        }
        let prefix = prefix.trim_end_matches('/');
        if path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
            || path.starts_with("/api/")
        {
            return normalize(path);
        }
        return normalize(&join_path(prefix, path));
    }
    path.starts_with('/').then(|| normalize(path)).flatten()
}

fn route_fields(
    tokens: &[Token<'_>],
    start: usize,
    end: usize,
    values: &Strings,
) -> Option<(String, String)> {
    let mut verb = None;
    let mut path = None;
    for (a, b) in arguments(tokens, start, end) {
        if b <= a + 2 || tokens[a + 1].text != ":" {
            continue;
        }
        let key = tokens[a].text;
        match literal(key).unwrap_or(key) {
            "method" => verb = method(tokens, a + 2, b, values),
            "path" => path = expression(tokens, a + 2, b, values),
            _ => {}
        }
    }
    Some((verb?, path?))
}

fn method_path(
    tokens: &[Token<'_>],
    start: usize,
    end: usize,
    values: &Strings,
) -> Option<(String, String)> {
    let args = arguments(tokens, start, end);
    let &[(a, b), (c, d), ..] = &args[..] else {
        return None;
    };
    Some((
        method(tokens, a, b, values)?,
        expression(tokens, c, d, values)?,
    ))
}

fn tables(tokens: &[Token<'_>], values: &Strings, prefix: Option<&str>, routes: &mut Routes) {
    let mut index = 0;
    while let Some(token) = tokens.get(index) {
        let entry = match (token.text, token.close) {
            ("{", Some(close)) => route_fields(tokens, index, close, values),
            ("[", Some(close)) => method_path(tokens, index, close, values),
            _ => literal(token.text)
                .and_then(|value| value.split_once(' '))
                .map(|(method, path)| (method.into(), path.into())),
        };
        if let Some((method, path)) = entry
            && let Some(path) = ts_path(&path, prefix)
        {
            super::add(routes, &method, &path);
            index = token.close.unwrap_or(index);
        }
        index += 1;
    }
}

pub(super) fn definitions(input: &str) -> Routes {
    let tokens = syntax(input);
    let values = constants(&tokens);
    let (_, prefixes) = prefix_candidates(&tokens, &values);
    let prefix = declared_prefix(&values)
        .or_else(|| (prefixes.len() == 1).then(|| prefixes.first().unwrap().as_str()));
    let mut routes = Routes::new();
    tables(&tokens, &values, prefix, &mut routes);
    routes
}

fn single_prefix(prefixes: &BTreeSet<String>) -> Option<&str> {
    (prefixes.len() == 1).then(|| prefixes.first().unwrap().as_str())
}

type Branch = (Option<String>, Option<String>);

fn predicate(
    tokens: &[Token<'_>],
    constants: &Strings,
    relative: &Strings,
    prefix: Option<&str>,
) -> Branch {
    if let Some(operator) =
        top_level(tokens, 0, tokens.len()).find(|&i| matches!(tokens[i].text, "===" | "=="))
        && operator > 0
        && let Some(value) = expression(tokens, operator + 1, tokens.len(), constants)
    {
        let subject = tokens[operator - 1].text;
        if matches!(subject, "method" | "Method") && valid_method(&value) {
            return (Some(value.to_ascii_uppercase()), None);
        }
        if path_subject(subject, relative) {
            return (
                None,
                ts_path(&value, subject_prefix(subject, relative, prefix)),
            );
        }
    }
    if tokens.first().is_none_or(|token| token.text == "!") {
        return (None, None);
    }
    if let Some(index) = tokens.iter().position(|token| token.text == "startsWith")
        && index >= 2
        && tokens[index - 1].text == "."
        && path_subject(tokens[index - 2].text, relative)
        && tokens.get(index + 1).and_then(|token| token.close) == Some(tokens.len() - 1)
        && let Some(value) = expression(tokens, index + 2, tokens.len() - 1, constants)
    {
        let scoped = subject_prefix(tokens[index - 2].text, relative, prefix);
        // A trailing slash denotes the base of a path family.
        return (None, ts_path(&value, scoped));
    }
    static MATCHER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"\(\?<[^>]+>[^/]*\)|\(\[\^/\]\+\)|\[\^/\]\+|\([^/]+\)|\\[dw]\+|\\d\{[0-9,]+\}|\.\+"#,
        )
        .unwrap()
    });
    for window in tokens.windows(5) {
        let regex_arg = if window[1].text == "."
            && matches!(window[2].text, "test" | "exec")
            && window[3].text == "("
            && path_subject(window[4].text, relative)
        {
            Some((window[0].text, window[4].text))
        } else if window[1].text == "."
            && window[2].text == "match"
            && window[3].text == "("
            && path_subject(window[0].text, relative)
        {
            Some((window[4].text, window[0].text))
        } else {
            None
        };
        if let Some((value, subject)) = regex_arg
            && let Some((pattern, _flags)) =
                value.strip_prefix('/').and_then(|v| v.rsplit_once('/'))
        {
            let path = MATCHER
                .replace_all(
                    pattern.trim_start_matches('^').trim_end_matches('$'),
                    ":param",
                )
                .replace(r"\/", "/");
            if path.starts_with('/')
                && path.split('/').nth(1) != Some(":param")
                && !pattern.contains('|')
            {
                return (
                    None,
                    ts_path(&path, subject_prefix(subject, relative, prefix)),
                );
            }
        }
    }
    (None, None)
}

fn predicate_with_indices(
    tokens: &[Token<'_>],
    start: usize,
    end: usize,
    constants: &Strings,
    relative: &Strings,
    prefix: Option<&str>,
) -> Branch {
    let term = tokens[start..end]
        .iter()
        .map(|token| Token {
            text: token.text,
            close: token.close.and_then(|close| close.checked_sub(start)),
        })
        .collect::<Vec<_>>();
    predicate(&term, constants, relative, prefix)
}

fn branches(
    tokens: &[Token<'_>],
    mut start: usize,
    mut end: usize,
    constants: &Strings,
    relative: &Strings,
    prefix: Option<&str>,
) -> BTreeSet<Branch> {
    while start < end && tokens[start].text == "(" && tokens[start].close == Some(end - 1) {
        start += 1;
        end -= 1;
    }
    let join = |op| top_level(tokens, start, end).filter(move |&index| tokens[index].text == op);
    let mut alternatives = join("||").peekable();
    if alternatives.peek().is_some() {
        let mut combined = BTreeSet::new();
        for boundary in alternatives.chain(std::iter::once(end)) {
            combined.extend(branches(
                tokens, start, boundary, constants, relative, prefix,
            ));
            start = boundary + 1;
        }
        return combined;
    }
    let mut terms = join("&&").peekable();
    if terms.peek().is_none() {
        return BTreeSet::from([predicate_with_indices(
            tokens, start, end, constants, relative, prefix,
        )]);
    }

    let mut combined = BTreeSet::from([(None, None)]);
    for boundary in terms.by_ref().chain(std::iter::once(end)) {
        let next = branches(tokens, start, boundary, constants, relative, prefix);
        let mut intersection = BTreeSet::new();
        for (method, path) in &combined {
            for (other_method, other_path) in &next {
                if (method.is_none() || other_method.is_none() || method == other_method)
                    && (path.is_none() || other_path.is_none() || path == other_path)
                {
                    intersection.insert((
                        method.clone().or_else(|| other_method.clone()),
                        path.clone().or_else(|| other_path.clone()),
                    ));
                }
            }
        }
        combined = intersection;
        start = boundary + 1;
    }
    combined
}

fn dispatch(
    tokens: &[Token<'_>],
    values: &Strings,
    relative: &Strings,
    prefix: Option<&str>,
    routes: &mut Routes,
) {
    // Guarded branches often repeat a case handled by the dispatcher. Preserve method-specific pairs.
    for (index, window) in tokens.windows(2).enumerate() {
        let Some(close) = window[1].close.filter(|_| window[1].text == "(") else {
            continue;
        };
        match window[0].text {
            "if" if index == 0 || tokens[index - 1].text != "." => {
                for (verb, path) in branches(tokens, index + 2, close, values, relative, prefix) {
                    if let Some(path) = path {
                        super::add(routes, verb.as_deref().unwrap_or("ANY"), &path);
                    }
                }
            }
            "switch"
                if close > index + 2
                    && path_subject(tokens[close - 1].text, relative)
                    && tokens.get(close + 1).is_some_and(|token| token.text == "{")
                    && let Some(body) = tokens[close + 1].close =>
            {
                let subject = tokens[close - 1].text;
                for item in top_level(tokens, close + 2, body) {
                    if tokens[item].text == "case"
                        && let Some((path, next)) = expr(tokens, item + 1, body, values)
                        && tokens.get(next).is_some_and(|token| token.text == ":")
                        && let Some(path) =
                            ts_path(&path, subject_prefix(subject, relative, prefix))
                    {
                        super::add(routes, "ANY", &path);
                    }
                }
            }
            "route" | "handle" => {
                if let Some((method, path)) = method_path(tokens, index + 1, close, values)
                    && let Some(path) = ts_path(&path, prefix)
                {
                    super::add(routes, &method, &path);
                }
            }
            name if super::valid_method(name) && index > 0 && tokens[index - 1].text == "." => {
                let args = arguments(tokens, index + 1, close);
                if let [(a, b), _, ..] = args.as_slice()
                    && let Some(path) = expression(tokens, *a, *b, values)
                    && let Some(path) = ts_path(&path, prefix)
                {
                    super::add(routes, name, &path);
                }
            }
            _ => {}
        }
    }
}

fn collect_mock(
    input: &str,
    forwarded: &BTreeMap<String, BTreeSet<String>>,
    route_prefix: Option<&str>,
) -> Routes {
    let tokens = syntax(input);
    let values = constants(&tokens);
    let (mut relative, prefixes) = prefix_candidates(&tokens, &values);
    for window in tokens.windows(4) {
        if window[0].text == "function"
            && window[2].text == "("
            && let Some(prefix) = forwarded.get(window[1].text).and_then(single_prefix)
        {
            relative.insert(window[3].text.into(), prefix.into());
        }
    }
    let known_paths = relative
        .values()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let dispatch_prefix = declared_prefix(&values)
        .or_else(|| (known_paths.len() == 1).then(|| *known_paths.first().unwrap()));
    let table_prefix = declared_prefix(&values)
        .or_else(|| single_prefix(&prefixes))
        .or_else(|| {
            relative
                .is_empty()
                .then_some(route_prefix)
                .flatten()
                .filter(|_| {
                    tokens
                        .windows(2)
                        .any(|window| window[0].text == "route" && window[1].text == "(")
                })
        });
    let mut routes = Routes::new();
    tables(&tokens, &values, table_prefix, &mut routes);
    dispatch(
        &tokens,
        &values,
        &relative,
        dispatch_prefix.or(table_prefix),
        &mut routes,
    );
    routes.retain(|(_, path)| {
        path.starts_with("/api/")
            || table_prefix
                .into_iter()
                .chain(known_paths.iter().copied())
                .any(|p| {
                    path == p
                        || path
                            .strip_prefix(p.trim_end_matches('/'))
                            .is_some_and(|rest| rest.starts_with('/'))
                })
    });
    routes
}

#[cfg(test)]
pub(super) fn parse_mock(input: &str) -> Routes {
    collect_mock(input, &BTreeMap::new(), None)
}

pub(super) fn mock(path: &Path) -> Result<Routes> {
    let mut inputs = Vec::new();
    let mut routes = Routes::new();
    let mut replacements = BTreeSet::new();
    let mut forwarded = BTreeMap::<String, BTreeSet<String>>::new();
    for file in crate::backend::source_files(path)? {
        let name = file
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if name.contains(".test.") || name.contains(".spec.") || name.ends_with("_test.go") {
            continue;
        }
        match file.extension().and_then(|ext| ext.to_str()) {
            Some("go") => {
                routes.extend(
                    go::parse(&fs::read_to_string(file)?)
                        .into_iter()
                        .filter(|(_, path)| path.starts_with("/api/")),
                );
            }
            Some("ts" | "tsx" | "js" | "jsx" | "mts" | "mjs") => {
                let input = fs::read_to_string(file)?;
                let tokens = syntax(&input);
                let values = constants(&tokens);
                let (relative, prefixes) = prefix_candidates(&tokens, &values);
                if relative.is_empty() {
                    replacements.extend(prefixes);
                }
                for window in tokens.windows(3) {
                    if window[1].text == "("
                        && let Some(prefix) = relative.get(window[2].text)
                    {
                        forwarded
                            .entry(window[0].text.to_owned())
                            .or_default()
                            .insert(prefix.clone());
                    }
                }
                inputs.push(input);
            }
            _ => {}
        }
    }
    for input in inputs {
        routes.extend(collect_mock(
            &input,
            &forwarded,
            single_prefix(&replacements),
        ));
    }
    Ok(routes)
}
