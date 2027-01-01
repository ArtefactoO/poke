use super::{Routes, Strings, Token, arguments, expr, join_path, method, syntax, top_level};
use anyhow::Result;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

pub(super) fn scan(path: &Path) -> Result<Routes> {
    let mut directories = BTreeMap::<PathBuf, Vec<(bool, String)>>::new();
    let single = path.is_file();
    let files = if single {
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::read_dir(dir)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()?
    } else {
        crate::backend::source_files(path)?
    };
    for file in files {
        let name = file
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if name.ends_with(".go") && !name.ends_with("_test.go") && file.is_file() {
            directories
                .entry(file.parent().unwrap_or(Path::new(".")).into())
                .or_default()
                .push((
                    !single || file.file_name() == path.file_name(),
                    fs::read_to_string(file)?,
                ));
        }
    }
    let files = directories
        .iter()
        .map(|(dir, sources)| {
            (
                dir,
                sources
                    .iter()
                    .map(|(scan, source)| (*scan, syntax(source)))
                    .collect::<Vec<_>>(),
            )
        })
        .collect::<Vec<_>>();
    let packages = files
        .iter()
        .map(|(dir, files)| {
            (
                dir.as_path(),
                (
                    package_constants(files),
                    files.iter().find_map(|(_, tokens)| {
                        tokens
                            .windows(2)
                            .find(|tokens| tokens[0].text == "package")
                            .map(|tokens| tokens[1].text)
                    }),
                ),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let module = path.ancestors().find_map(|dir| {
        let contents = fs::read_to_string(dir.join("go.mod")).ok()?;
        let name = contents
            .lines()
            .find_map(|line| line.trim().strip_prefix("module "))?;
        Some((dir, name.trim().to_owned()))
    });
    let mut routes = Routes::new();
    for (dir, files) in &files {
        let mut constants = packages[dir.as_path()].0.clone();
        if let Some((root, name)) = &module {
            for (_, tokens) in files {
                for (alias, import) in imports(tokens) {
                    if let Some(target) = import
                        .strip_prefix(name)
                        .and_then(|path| path.strip_prefix('/'))
                        && let Some((imported, Some(package))) =
                            packages.get(root.join(target).as_path())
                    {
                        let alias = alias.unwrap_or(package);
                        for (key, value) in imported {
                            if key.starts_with(char::is_uppercase) {
                                constants.insert(format!("{alias}.{key}"), value.clone());
                            }
                        }
                    }
                }
            }
        }
        let functions = files
            .iter()
            .flat_map(|(_, tokens)| functions_in(tokens))
            .collect();
        let mut factories = FactoryMounts::default();
        for (_, tokens) in files {
            factories.scan(tokens);
        }
        for (_, tokens) in files.iter().filter(|(scan, _)| *scan) {
            walk(
                tokens,
                0,
                tokens.len(),
                &constants,
                &[],
                &Mounts::new(),
                &functions,
                &factories,
                &mut Vec::new(),
                0,
                &mut routes,
            );
        }
    }
    Ok(routes)
}

fn package_constants(files: &[(bool, Vec<Token<'_>>)]) -> Strings {
    let mut constants = Strings::new();
    for _ in 0..64 {
        let previous = constants.clone();
        for (_, tokens) in files {
            for index in top_level(tokens, 0, tokens.len()) {
                if matches!(tokens[index].text, "const" | "var") {
                    declare(tokens, index, tokens.len(), &mut constants);
                }
            }
        }
        if previous == constants {
            break;
        }
    }
    constants
}

fn imports<'a>(tokens: &[Token<'a>]) -> Vec<(Option<&'a str>, &'a str)> {
    let mut imports = Vec::new();
    for index in top_level(tokens, 0, tokens.len()) {
        if tokens[index].text != "import" || index + 1 >= tokens.len() {
            continue;
        }
        let start = index + 1;
        if tokens[start].text == "("
            && let Some(end) = tokens[start].close
        {
            let mut alias = None;
            for token in &tokens[start + 1..end] {
                if let Some(import) = super::literal(token.text) {
                    imports.push((alias.take(), import));
                } else {
                    alias = Some(token.text);
                }
            }
        } else if let Some(import) = super::literal(tokens[start].text) {
            imports.push((None, import));
        } else if let Some(import) = tokens
            .get(start + 1)
            .and_then(|token| super::literal(token.text))
        {
            imports.push((Some(tokens[start].text), import));
        }
    }
    imports
}

type Functions<'a> = BTreeMap<&'a str, (&'a [Token<'a>], usize, usize, usize)>;
type Mounts<'a> = BTreeMap<&'a str, Vec<(&'a str, Mount)>>;

fn functions_in<'a>(tokens: &'a [Token<'a>]) -> Functions<'a> {
    top_level(tokens, 0, tokens.len())
        .filter_map(|index| {
            if tokens[index].text != "func" || tokens.get(index + 2)?.text != "(" {
                return None;
            }
            let params = index + 2;
            let end = tokens[params].close?;
            let body = top_level(tokens, end + 1, tokens.len())
                .find(|&i| matches!(tokens[i].text, "{" | "func"))?;
            (tokens[body].text == "{").then_some((
                tokens[index + 1].text,
                (tokens, params, body, tokens[body].close?),
            ))
        })
        .collect()
}

#[derive(Default)]
struct FactoryMounts<'a> {
    handlers: BTreeMap<usize, usize>,
    calls: BTreeSet<usize>,
    names: BTreeSet<&'a str>,
}

impl<'a> FactoryMounts<'a> {
    fn scan(&mut self, tokens: &[Token<'a>]) {
        self.scan_scope(tokens, 0, tokens.len(), &BTreeMap::new(), 0);
    }

    fn scan_scope(
        &mut self,
        tokens: &[Token<'a>],
        start: usize,
        end: usize,
        inherited: &BTreeMap<&'a str, usize>,
        depth: usize,
    ) {
        if depth >= 64 {
            return;
        }
        let mut bindings = inherited.clone();
        for index in top_level(tokens, start, end) {
            if let Some((name, rhs)) = factory_assignment(tokens, index, end) {
                if call(tokens, rhs).is_some_and(|(_, _, close)| {
                    close < end
                        && tokens
                            .get(close + 1)
                            .is_none_or(|token| !matches!(token.text, "." | "[" | "(" | "+" | ","))
                }) {
                    bindings.insert(name, rhs);
                } else {
                    bindings.remove(name);
                }
            }
            if index > 0
                && tokens[index - 1].text == "."
                && let Some((method @ ("Mount" | "Handle" | "HandleFunc"), open, close)) =
                    call(tokens, index)
                && let Some((handler, _)) =
                    mount_handler(tokens, method, &arguments(tokens, open, close))
                && let Some(factory) = call(tokens, handler)
                    .map(|_| handler)
                    .or_else(|| bindings.get(tokens[handler].text).copied())
            {
                self.handlers.insert(token_id(tokens, handler), factory);
                self.calls.insert(token_id(tokens, factory));
                self.names.insert(tokens[factory].text);
            }
            if let Some(close) = tokens[index].close {
                self.scan_scope(tokens, index + 1, close, &bindings, depth + 1);
            }
        }
    }

    fn call_at(&self, tokens: &[Token<'_>], handler: usize) -> Option<usize> {
        self.handlers.get(&token_id(tokens, handler)).copied()
    }
}

fn token_id(tokens: &[Token<'_>], index: usize) -> usize {
    tokens[index].text.as_ptr() as usize
}

fn factory_assignment<'a>(
    tokens: &[Token<'a>],
    index: usize,
    end: usize,
) -> Option<(&'a str, usize)> {
    let name = tokens[index].text;
    if !name.starts_with(|ch: char| ch == '_' || ch.is_alphabetic())
        || (index > 0 && matches!(tokens[index - 1].text, "." | ","))
    {
        return None;
    }
    let rhs = match (tokens.get(index + 1)?.text, tokens.get(index + 2)?.text) {
        (":", "=") => index + 3,
        ("=", _) => index + 2,
        _ => return None,
    };
    (rhs < end).then_some((name, rhs))
}

pub(super) fn parse(input: &str) -> Routes {
    let tokens = syntax(input);
    let mut routes = Routes::new();
    let mut factories = FactoryMounts::default();
    factories.scan(&tokens);
    walk(
        &tokens,
        0,
        tokens.len(),
        &Strings::new(),
        &[],
        &Mounts::new(),
        &functions_in(&tokens),
        &factories,
        &mut Vec::new(),
        0,
        &mut routes,
    );
    routes
}

fn assignment(tokens: &[Token<'_>], index: usize, end: usize, values: &mut Strings) {
    let name = tokens[index].text;
    let mut start = index + 1;
    if tokens.get(start + 1).is_some_and(|token| token.text == "=")
        && tokens[start]
            .text
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_')
    {
        start += 1;
    }
    if tokens.get(start).is_some_and(|token| token.text == ":") {
        start += 1;
    }
    if start < end
        && tokens[start].text == "="
        && let Some((value, _)) = expr(tokens, start + 1, end, values)
    {
        values.insert(name.into(), value);
    }
}

fn declare(tokens: &[Token<'_>], index: usize, end: usize, values: &mut Strings) {
    if let Some(group) = tokens.get(index + 1).filter(|token| token.text == "(")
        && let Some(close) = group.close
    {
        for item in top_level(tokens, index + 2, close) {
            assignment(tokens, item, close, values);
        }
    } else if index + 1 < end {
        assignment(tokens, index + 1, end, values);
    }
}

fn call<'a>(tokens: &[Token<'a>], index: usize) -> Option<(&'a str, usize, usize)> {
    let name = tokens.get(index)?.text;
    let open = index + 1;
    let token = tokens.get(open)?;
    (token.text == "(").then_some((name, open, token.close?))
}

#[derive(Clone)]
struct Mount {
    outer: String,
    strip: Option<String>,
    method: Option<String>,
}

impl Mount {
    fn prefix(outer: String) -> Self {
        Self {
            outer,
            strip: None,
            method: None,
        }
    }

    fn external_path(&self, inner: &str) -> Option<String> {
        let Some(strip) = &self.strip else {
            return Some(join_path(&self.outer, inner));
        };
        specialize_outer(&self.outer, &format!("{strip}{inner}"))
    }
}

fn specialize_outer(pattern: &str, path: &str) -> Option<String> {
    let mut candidate = path.split('/');
    let mut parts = pattern.split('/').peekable();
    let mut external = Vec::new();
    while let Some(part) = parts.next() {
        let actual = candidate.next()?;
        if part == "{$}" {
            if !actual.is_empty() || candidate.next().is_some() {
                return None;
            }
        } else if parts.peek().is_none() && (part.is_empty() || part.ends_with("...}")) {
            external.push(actual);
            external.extend(candidate);
            return Some(external.join("/"));
        } else if part.starts_with('{') && part.ends_with('}') {
            if actual.is_empty() {
                return None;
            }
        } else if actual != part {
            let single_parameter = actual.starts_with(':')
                || (actual.starts_with('{')
                    && actual.ends_with('}')
                    && !actual.ends_with("...}")
                    && actual != "{$}");
            if part.is_empty() || !single_parameter {
                return None;
            }
            external.push(part);
            continue;
        }
        external.push(actual);
    }
    candidate.next().is_none().then(|| external.join("/"))
}

fn mount_handler(
    tokens: &[Token<'_>],
    name: &str,
    args: &[(usize, usize)],
) -> Option<(usize, Option<(usize, usize)>)> {
    let &[_, (handler, handler_end), ..] = args else {
        return None;
    };
    if name == "Mount" {
        return Some((handler, None));
    }
    if !matches!(name, "Handle" | "HandleFunc") {
        return None;
    }
    let (function, open, close) = call(tokens, handler + 2)?;
    if tokens.get(handler + 1)?.text != "." || function != "StripPrefix" || close + 1 != handler_end
    {
        return None;
    }
    let inner = arguments(tokens, open, close);
    let [(a, b), (sub, _)] = inner.as_slice() else {
        return None;
    };
    Some((*sub, Some((*a, *b))))
}

fn mount(
    tokens: &[Token<'_>],
    name: &str,
    args: &[(usize, usize)],
    values: &Strings,
) -> Option<(Mount, usize)> {
    let (handler, strip) = mount_handler(tokens, name, args)?;
    let (start, end) = args[0];
    let pattern = super::expression(tokens, start, end, values)?;
    let (method, outer) = if pattern.starts_with('/') {
        (None, pattern.as_str())
    } else if strip.is_some() {
        let (verb, path) = pattern.split_once(char::is_whitespace)?;
        if !path.trim_start().starts_with('/') || !super::valid_method(verb) {
            return None;
        }
        let method = verb.to_ascii_uppercase();
        ((method != "ANY").then_some(method), path.trim_start())
    } else {
        return None;
    };
    let strip = match strip {
        Some((a, b)) => Some(super::expression(tokens, a, b, values)?),
        None => None,
    };
    Some((
        Mount {
            outer: outer.into(),
            strip,
            method,
        },
        handler,
    ))
}

fn add_mounted<'a>(routes: &mut Routes, mut method: &'a str, path: &str, ancestry: &'a [Mount]) {
    let mut current = path.to_owned();
    for mount in ancestry.iter().rev() {
        if let Some(outer) = &mount.method {
            if method == "ANY" {
                method = outer;
            } else if !method.eq_ignore_ascii_case(outer) {
                return;
            }
        }
        let Some(path) = mount.external_path(&current) else {
            return;
        };
        current = path;
    }
    super::add(routes, method, &current);
}

// shortcut: resolve static registrations and simple literal loops; runtime handlers and dynamic router graphs require Go type analysis.
#[allow(clippy::too_many_arguments)]
fn walk<'a>(
    tokens: &'a [Token<'a>],
    start: usize,
    end: usize,
    inherited: &Strings,
    ancestry: &[Mount],
    inherited_mounts: &Mounts<'a>,
    functions: &Functions<'a>,
    factories: &FactoryMounts<'_>,
    calls: &mut Vec<usize>,
    depth: usize,
    routes: &mut Routes,
) {
    if depth >= 64 {
        return;
    }
    let mut values = inherited.clone();
    let mut mounted = inherited_mounts.clone();
    // A mux is often assembled before mounting. Collect its parents first.
    for index in top_level(tokens, start, end) {
        if index >= start + 2
            && tokens[index - 1].text == "."
            && let Some((name @ ("Mount" | "Handle" | "HandleFunc"), open, close)) =
                call(tokens, index)
            && let Some((mount, handler)) =
                mount(tokens, name, &arguments(tokens, open, close), &values)
            && matches!(
                tokens.get(handler + 1).map(|token| token.text),
                Some(")" | ",")
            )
        {
            mounted
                .entry(tokens[handler].text)
                .or_default()
                .push((tokens[index - 2].text, mount));
        }
        if matches!(tokens[index].text, "const" | "var") {
            declare(tokens, index, end, &mut values);
        }
        if tokens.get(index + 1).is_some_and(|token| token.text == ":")
            && tokens.get(index + 2).is_some_and(|token| token.text == "=")
        {
            assignment(tokens, index, end, &mut values);
        }
    }
    let mut local_functions = None;
    for index in top_level(tokens, start, end) {
        if tokens.get(index + 1).is_some_and(|token| token.text == ":")
            && tokens.get(index + 2).is_some_and(|token| token.text == "=")
            && tokens
                .get(index + 3)
                .is_some_and(|token| token.text == "func")
            && tokens.get(index + 4).is_some_and(|token| token.text == "(")
            && let Some(params_end) = tokens[index + 4].close
            && tokens
                .get(params_end + 1)
                .is_some_and(|token| token.text == "{")
            && let Some(body_end) = tokens[params_end + 1].close
        {
            local_functions
                .get_or_insert_with(|| functions.clone())
                .insert(
                    tokens[index].text,
                    (tokens, index + 4, params_end + 1, body_end),
                );
        }
    }
    let functions = local_functions.as_ref().unwrap_or(functions);
    let mut index = start;
    let mut values = inherited.clone();
    while index < end {
        let token = &tokens[index];
        if matches!(token.text, "const" | "var") {
            declare(tokens, index, end, &mut values);
            if tokens.get(index + 1).is_some_and(|token| token.text == "(")
                && let Some(close) = tokens[index + 1].close
            {
                index = close + 1;
                continue;
            }
        }
        if tokens.get(index + 1).is_some_and(|token| token.text == ":")
            && tokens.get(index + 2).is_some_and(|token| token.text == "=")
        {
            assignment(tokens, index, end, &mut values);
        }
        if let Some(cut) = tokens.get(index..index + 10)
            && [
                cut[1].text,
                cut[3].text,
                cut[5].text,
                cut[6].text,
                cut[8].text,
                cut[9].text,
            ] == [",", ",", ":", "=", ".", "Cut"]
            && let Some(("Cut", open, close)) = call(tokens, index + 9)
            && let [(a, b), (c, d)] = arguments(tokens, open, close).as_slice()
            && let Some(value) = super::expression(tokens, *a, *b, &values)
            && let Some(separator) = super::expression(tokens, *c, *d, &values)
            && let Some((before, after)) = value.split_once(&separator)
        {
            values.insert(cut[0].text.into(), before.into());
            values.insert(cut[2].text.into(), after.into());
        }
        if token.text == "for"
            && let Some(range) =
                (index + 1..(index + 8).min(end)).find(|&i| tokens[i].text == "range")
            && range >= index + 4
            && tokens[range - 2].text == ":"
            && tokens[range - 1].text == "="
            && tokens
                .get(range + 1)
                .is_some_and(|token| matches!(token.text, "[" | "map"))
            && let Some(list) = (range + 2..(range + 16).min(end)).find(|&i| tokens[i].text == "{")
            && let Some(list_end) = tokens[list].close
            && tokens
                .get(list_end + 1)
                .is_some_and(|token| token.text == "{")
            && let Some(body_end) = tokens[list_end + 1].close
        {
            let map = tokens[range + 1].text == "map";
            let variable = if map {
                tokens[index + 1].text
            } else {
                tokens[range - 3].text
            };
            for (a, mut b) in arguments(tokens, list, list_end) {
                if map {
                    b = top_level(tokens, a, b)
                        .find(|&i| tokens[i].text == ":")
                        .unwrap_or(a);
                }
                if let Some(value) = super::expression(tokens, a, b, &values) {
                    let mut locals = values.clone();
                    locals.insert(variable.into(), value);
                    walk(
                        tokens,
                        list_end + 2,
                        body_end,
                        &locals,
                        ancestry,
                        &mounted,
                        functions,
                        factories,
                        calls,
                        depth + 1,
                        routes,
                    );
                }
            }
            index = body_end + 1;
            continue;
        }
        if index >= 2
            && tokens[index - 1].text == "."
            && let Some((name, open, close)) = call(tokens, index)
            && (super::valid_method(name)
                || matches!(
                    name,
                    "Route" | "Mount" | "Handle" | "HandleFunc" | "Method" | "MethodFunc"
                ))
        {
            let args = arguments(tokens, open, close);
            let receiver = tokens[index - 2].text;
            let prefixes = receiver_prefixes(receiver, ancestry, &mounted, &mut Vec::new());
            for mut current in prefixes {
                if let Some((mount, handler)) = mount(tokens, name, &args, &values) {
                    let handler_name = tokens[handler].text;
                    if let Some(factory) = factories.call_at(tokens, handler)
                        && let Some((factory_name, handler_open, handler_end)) =
                            call(tokens, factory)
                        && let Some(&(body_tokens, params, body, body_end)) =
                            functions.get(factory_name)
                        && !calls.contains(&(body_tokens[body].text.as_ptr() as usize))
                    {
                        let mut locals = values.clone();
                        bind(
                            tokens,
                            handler_open,
                            handler_end,
                            &values,
                            body_tokens,
                            params,
                            &mut locals,
                        );
                        calls.push(body_tokens[body].text.as_ptr() as usize);
                        current.push(mount);
                        walk(
                            body_tokens,
                            body + 1,
                            body_end,
                            &locals,
                            &current,
                            &Mounts::new(),
                            functions,
                            factories,
                            calls,
                            depth + 1,
                            routes,
                        );
                        calls.pop();
                    } else if !mounted.contains_key(handler_name)
                        || !has_receiver(tokens, start, end, handler_name)
                    {
                        add_mounted(
                            routes,
                            mount.method.as_deref().unwrap_or("ANY"),
                            &mount.outer,
                            &current,
                        );
                    }
                } else if name == "Route" {
                    if let Some(&(a, b)) = args.first()
                        && let Some(path) = super::expression(tokens, a, b, &values)
                        && let Some(&(a, b)) = args.get(1)
                    {
                        current.push(Mount::prefix(path));
                        walk(
                            tokens,
                            a,
                            b,
                            &values,
                            &current,
                            &Mounts::new(),
                            functions,
                            factories,
                            calls,
                            depth + 1,
                            routes,
                        );
                    }
                } else {
                    register(tokens, name, close, &args, &values, &current, routes);
                }
            }
            index = close + 1;
            continue;
        }
        if let Some((name, open, close)) = call(tokens, index)
            && !factories.calls.contains(&token_id(tokens, index))
            && (index == 0 || tokens[index - 1].text != "func")
            && let Some(&(body_tokens, params, body, body_end)) = functions.get(name)
            && !calls.contains(&(body_tokens[body].text.as_ptr() as usize))
        {
            let mut locals = values.clone();
            if bind(
                tokens,
                open,
                close,
                &values,
                body_tokens,
                params,
                &mut locals,
            ) {
                calls.push(body_tokens[body].text.as_ptr() as usize);
                walk(
                    body_tokens,
                    body + 1,
                    body_end,
                    &locals,
                    ancestry,
                    &mounted,
                    functions,
                    factories,
                    calls,
                    depth + 1,
                    routes,
                );
                calls.pop();
            }
            index = close + 1;
            continue;
        }
        if token.text == "{"
            && let Some(close) = token.close
        {
            let mounted_factory = factories
                .names
                .iter()
                .filter_map(|name| functions.get(name))
                .any(|(source, _, body, _)| std::ptr::eq(*source, tokens) && *body == index);
            if !mounted_factory {
                walk(
                    tokens,
                    index + 1,
                    close,
                    &values,
                    ancestry,
                    &mounted,
                    functions,
                    factories,
                    calls,
                    depth + 1,
                    routes,
                );
            }
            index = close + 1;
            continue;
        }
        index += 1;
    }
}

fn has_receiver(tokens: &[Token<'_>], start: usize, end: usize, receiver: &str) -> bool {
    (start..end).any(|i| {
        tokens[i].text == receiver
            && tokens.get(i + 1).is_some_and(|token| token.text == ".")
            && call(tokens, i + 2).is_some_and(|(name, _, _)| {
                super::valid_method(name)
                    || matches!(
                        name,
                        "Route" | "Mount" | "Handle" | "HandleFunc" | "Method" | "MethodFunc"
                    )
            })
    })
}

fn receiver_prefixes<'a>(
    receiver: &'a str,
    ancestry: &[Mount],
    mounted: &Mounts<'a>,
    parents: &mut Vec<&'a str>,
) -> Vec<Vec<Mount>> {
    if parents.len() >= 64 || parents.contains(&receiver) {
        return Vec::new();
    }
    let Some(paths) = mounted.get(receiver) else {
        return vec![ancestry.to_vec()];
    };
    parents.push(receiver);
    let mut result = Vec::new();
    for (parent, mount) in paths {
        result.extend(
            receiver_prefixes(parent, ancestry, mounted, parents)
                .into_iter()
                .map(|mut chain| {
                    chain.push(mount.clone());
                    chain
                }),
        );
    }
    parents.pop();
    result
}

fn bind(
    call_tokens: &[Token<'_>],
    open: usize,
    close: usize,
    values: &Strings,
    body_tokens: &[Token<'_>],
    params: usize,
    locals: &mut Strings,
) -> bool {
    let mut bound = false;
    for ((start, end), (parameter, _)) in
        arguments(call_tokens, open, close)
            .into_iter()
            .zip(arguments(
                body_tokens,
                params,
                body_tokens[params].close.unwrap_or(params),
            ))
    {
        if let Some(value) = super::expression(call_tokens, start, end, values) {
            locals.insert(body_tokens[parameter].text.into(), value);
            bound = true;
        }
    }
    bound
}

fn register(
    tokens: &[Token<'_>],
    name: &str,
    close: usize,
    args: &[(usize, usize)],
    values: &Strings,
    ancestry: &[Mount],
    routes: &mut Routes,
) {
    let explicit = matches!(name, "Method" | "MethodFunc");
    let Some(&(a, b)) = args.get(usize::from(explicit)) else {
        return;
    };
    if args.len() < 2 + usize::from(explicit) {
        return;
    }
    let Some(pattern) = super::expression(tokens, a, b, values) else {
        return;
    };
    let mut methods = Vec::new();
    let path = if explicit {
        let (a, b) = args[0];
        methods.extend(method(tokens, a, b, values));
        pattern.as_str()
    } else if matches!(name, "Handle" | "HandleFunc") {
        if let Some((method, path)) = pattern.split_once(' ') {
            methods.push(method.into());
            path
        } else {
            if tokens.get(close + 1).is_some_and(|token| token.text == ".")
                && let Some(("Methods", open, close)) = call(tokens, close + 2)
            {
                methods.extend(
                    arguments(tokens, open, close)
                        .into_iter()
                        .filter_map(|(a, b)| method(tokens, a, b, values)),
                );
            } else {
                methods.push("ANY".into());
            }
            pattern.as_str()
        }
    } else {
        methods.push(name.into());
        pattern.as_str()
    };
    if path.starts_with('/') {
        for method in methods {
            add_mounted(routes, &method, path, ancestry);
        }
    }
}
