use super::{call, imports, mount_handler};
use crate::contract::{Token, arguments, top_level};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct FactoryMounts<'a> {
    handlers: BTreeMap<usize, usize>,
    pub(super) wrappers: BTreeSet<usize>,
    pub(super) calls: BTreeSet<usize>,
    pub(super) names: BTreeSet<&'a str>,
}

impl<'a> FactoryMounts<'a> {
    pub(super) fn scan(&mut self, tokens: &[Token<'a>]) {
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

    pub(super) fn call_at(&self, tokens: &[Token<'_>], handler: usize) -> Option<usize> {
        self.handlers.get(&token_id(tokens, handler)).copied()
    }
}

pub(super) fn token_id(tokens: &[Token<'_>], index: usize) -> usize {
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

struct Function<'a> {
    receiver: Option<(&'a str, &'a str)>,
    name: &'a str,
    params: Vec<(usize, usize)>,
    body: usize,
    end: usize,
}

fn typed_name<'a>(tokens: &[Token<'a>]) -> Option<(&'a str, &'a str)> {
    match tokens {
        [name, typ] | [name, Token { text: "*", .. }, typ] => Some((name.text, typ.text)),
        _ => None,
    }
}

fn declarations<'a>(tokens: &'a [Token<'a>]) -> impl Iterator<Item = Function<'a>> {
    top_level(tokens, 0, tokens.len()).filter_map(|i| {
        if tokens[i].text != "func" {
            return None;
        }
        let start = i + 1;
        let (receiver, name) = if tokens.get(start)?.text == "(" {
            let close = tokens[start].close?;
            (Some(typed_name(&tokens[start + 1..close])?), close + 1)
        } else {
            (None, start)
        };
        let open = name + 1;
        let close = tokens
            .get(open)?
            .close
            .filter(|_| tokens[open].text == "(")?;
        let body = top_level(tokens, close + 1, tokens.len())
            .find(|&i| matches!(tokens[i].text, "{" | "func"))?;
        (tokens[body].text == "{").then_some(Function {
            receiver,
            name: tokens[name].text,
            params: arguments(tokens, open, close),
            body,
            end: tokens[body].close?,
        })
    })
}

fn forwards_pattern(tokens: &[Token<'_>], function: &Function<'_>, http: &str) -> bool {
    let [(a, b), (c, _), ..] = function.params.as_slice() else {
        return false;
    };
    let [mux, star, package, dot, mux_type] = &tokens[*a..*b] else {
        return false;
    };
    // A type can apply to several preceding parameter names in Go.
    let pattern = tokens[*c].text;
    let pattern_type = function.params[1..].iter().find(|&&(a, b)| b > a + 1);
    if [star.text, package.text, dot.text, mux_type.text] != ["*", http, ".", "ServeMux"]
        || !pattern_type.is_some_and(|&(a, b)| b == a + 2 && tokens[a + 1].text == "string")
    {
        return false;
    }
    let i = function.body + 1;
    if tokens[i].text == mux.text
        && tokens.get(i + 1).is_some_and(|t| t.text == ".")
        && let Some(("HandleFunc", open, close)) = call(tokens, i + 2)
        && let [arg, _] = arguments(tokens, open, close).as_slice()
    {
        arg.1 == arg.0 + 1 && tokens[arg.0].text == pattern
    } else {
        false
    }
}

impl<'a> FactoryMounts<'a> {
    pub(super) fn index_wrappers(&mut self, files: impl Iterator<Item = &'a [Token<'a>]> + Clone) {
        let mut wrappers = BTreeSet::new();
        for tokens in files.clone() {
            if let Some((alias, _)) = imports(tokens)
                .into_iter()
                .find(|&(_, path)| path == "net/http")
            {
                for function in declarations(tokens) {
                    if let Some((_, typ)) = function.receiver
                        && forwards_pattern(tokens, &function, alias.unwrap_or("http"))
                    {
                        wrappers.insert((typ, function.name));
                    }
                }
            }
        }
        for tokens in files {
            for function in declarations(tokens) {
                let bindings = function
                    .receiver
                    .into_iter()
                    .chain(
                        function
                            .params
                            .iter()
                            .filter_map(|&(a, b)| typed_name(&tokens[a..b])),
                    )
                    .collect::<BTreeMap<_, _>>();
                // shortcut: direct calls on typed receivers, use an inventory for indirect calls.
                for i in top_level(tokens, function.body + 1, function.end) {
                    if tokens[i].text == "."
                        && let Some(typ) = bindings.get(tokens[i - 1].text)
                        && let Some((name, _, _)) = call(tokens, i + 1)
                        && wrappers.contains(&(*typ, name))
                        && tokens
                            .get(i.saturating_sub(2))
                            .is_none_or(|t| t.text != ".")
                    {
                        self.wrappers.insert(token_id(tokens, i + 1));
                    }
                }
            }
        }
    }
}
