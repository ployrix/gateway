//! NGINX's `if`: what can be said about a condition before a request comes.
//!
//! Most conditions in real configurations ask how the visitor came
//! (`$scheme`, `$server_port`, `X-Forwarded-Proto` of a proxy in front) or
//! by which name (`$host`). A server's lines are read once for each such
//! kind of request ([`Kind`]): the lines of an `if` that is true then stand
//! there by themselves, and those of one that is not are gone. What asks for
//! more than that (a cookie, an address) stays a condition.

use std::borrow::Cow;
use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};

use super::Import;
use super::nginx::{Directive, at, handed_on, text};
use ployrix_gateway_config::path_regex::quoted;

/// What some requests have in a header.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Has {
    /// This text.
    Text(String),
    /// None that a condition names, but one in which this expression is
    /// found, and none that comes before it among theirs.
    Like(String),
    /// Neither.
    Other,
}

/// An expression that every value but an empty one has.
pub(super) const ANY: &str = ".";

/// A header of a proxy in front, in some requests.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Header {
    pub name: &'static str,
    pub has: Has,
    /// Whether each expression that conditions look for is found in it;
    /// `None` where some have it and some do not.
    found: Vec<Option<bool>>,
}

#[cfg(test)]
impl Header {
    pub fn of(name: &'static str, value: &str) -> Self {
        Self {
            name,
            has: Has::Text(value.into()),
            found: Vec::new(),
        }
    }
}

/// The headers of some requests, by which a proxy in front says how they
/// came to it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Said {
    pub headers: Vec<Header>,
    /// A request may have what two of them ask for: the greater counts.
    pub rank: i32,
}

impl Said {
    /// How many headers a route for these asks for, and how many of them by
    /// their value: the gateway looks at those with more of them first.
    pub fn asks(&self) -> (usize, usize) {
        let exact = |h: &&Header| matches!(&h.has, Has::Text(text) if !text.is_empty());
        (
            self.headers.len(),
            self.headers.iter().filter(exact).count(),
        )
    }
}

impl std::fmt::Display for Said {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, Header { name, has, .. }) in self.headers.iter().enumerate() {
            let and = if i > 0 { ", " } else { "" };
            match has {
                Has::Text(text) if text.is_empty() => write!(f, "{and}{name}: an empty value")?,
                Has::Text(text) => write!(f, "{and}{name}: {text}")?,
                Has::Like(x) => write!(f, "{and}{name} ~ {x}")?,
                Has::Other => write!(f, "{and}{name}: any other value")?,
            }
        }
        Ok(())
    }
}

/// Requests that a server's conditions do not tell apart.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Kind {
    pub hosts: Vec<String>,
    /// Only those with these headers.
    pub forwarded: Option<Said>,
}

/// How the requests of a scheme come to a server.
#[derive(Debug, Clone, Copy)]
pub(super) struct Came<'a> {
    pub https: bool,
    /// `None` where they come by several.
    pub port: Option<&'a str>,
}

/// Variables of the whole configuration.
#[derive(Debug, Default)]
pub(super) struct Maps {
    /// `map`s of the `http` level, by the variable each sets.
    maps: HashMap<String, Directive>,
    /// Those that something writes which is not followed here, or at a time
    /// that is not known: they never have a known value.
    others: HashSet<String>,
    /// Those whose value a script makes when somebody looks at them.
    scripts: HashSet<String>,
}

impl Maps {
    /// Takes a line of the `http` level, with all in it.
    pub fn add(&mut self, d: &Directive) {
        if let ("map", [_, to]) = (d.name.as_str(), d.args.as_slice()) {
            let name = to.trim_start_matches('$').to_owned();
            self.maps.insert(name, d.clone());
            // Its expressions are looked for when the variable is asked for.
            for d in d.block.iter().flatten() {
                self.others.extend(groups(&d.name));
            }
        }
        self.look_for_others(d);
    }

    fn look_for_others(&mut self, d: &Directive) {
        let name = d.name.as_str();
        if let ("js_set" | "perl_set", Some(v)) = (name, d.args.first()) {
            (self.scripts).insert(v.trim_start_matches('$').to_ascii_lowercase());
        }
        let sets = match name {
            "geo" | "split_clients" => d.args.last(),
            "keyval" => d.args.get(1),
            _ if name.ends_with("_set") || name == "js_var" => d.args.first(),
            _ => None,
        };
        // `geoip2` has a block with a line for each.
        let lines = (d.block.iter().flatten()).filter(|_| name == "geoip2");
        let names = lines.map(|d| &d.name).chain(sets);
        (self.others).extend(names.filter_map(|n| Some(n.strip_prefix('$')?.to_ascii_lowercase())));
        for d in d.block.iter().flatten() {
            self.look_for_others(d);
        }
    }

    /// Takes what a `map` makes of a script's value for a script's too, once
    /// all lines are in.
    pub fn follow_scripts(&mut self) {
        let mut made: HashMap<&str, Vec<&str>> = HashMap::new();
        for (name, map) in &self.maps {
            for of in made_of(map).flat_map(variables) {
                made.entry(of).or_default().push(name);
            }
        }
        let mut left: Vec<String> = self.scripts.iter().cloned().collect();
        while let Some(of) = left.pop() {
            for name in made.get(of.as_str()).into_iter().flatten() {
                if self.scripts.insert((*name).to_owned()) {
                    left.push((*name).to_owned());
                }
            }
        }
    }

    /// Whether NGINX runs a script for this line before it goes on. One may
    /// write whatever `set` may.
    fn runs_script(&self, d: &Directive) -> bool {
        let looks = !self.scripts.is_empty() && (in_order(d) || d.name == "try_files");
        let mut asked = d.args.iter().flat_map(|a| variables(a));
        d.name.starts_with("set_by_lua") || looks && asked.any(|v| self.scripts.contains(v))
    }
}

/// The texts that the variable of a `map` is made of.
fn made_of(map: &Directive) -> impl Iterator<Item = &str> {
    let values = map.block.iter().flatten().flat_map(|d| &d.args);
    (map.args.iter().take(1).chain(values)).map(String::as_str)
}

/// Writes the names of variables in small letters: NGINX does not tell them
/// apart by case.
pub(super) fn lower_names(block: &mut [Directive]) {
    for d in block {
        let mut expression = d.name == "rewrite";
        // The path of a location is taken as it stands.
        let texts = d.args.iter_mut().filter(|_| d.name != "location");
        for a in texts {
            // A `$` in an expression is no variable.
            let next = matches!(a.as_str(), "~" | "~*" | "!~" | "!~*");
            if !std::mem::replace(&mut expression, next) && !a.starts_with('~') {
                lower_names_of(a);
            }
        }
        lower_names(d.block.as_deref_mut().unwrap_or_default());
    }
}

fn lower_names_of(text: &mut str) {
    let mut from = 0;
    while let Some(at) = text[from..].find('$') {
        let name = variable(&text[from + at + 1..]).0.len();
        // With the `{` before it.
        let end = (from + at + 1 + name + usize::from(text[from + at + 1..].starts_with('{')))
            .min(text.len());
        text[from + at..end].make_ascii_lowercase();
        from = end;
    }
}

/// The names of the groups in an expression: what each finds becomes a
/// variable.
fn groups(x: &str) -> impl Iterator<Item = String> {
    x.split("(?").skip(1).filter_map(|g| {
        let g = g.strip_prefix('P').unwrap_or(g);
        let (name, _) = match g.strip_prefix('\'') {
            Some(g) => g.split_once('\'')?,
            None => g.strip_prefix('<')?.split_once('>')?,
        };
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        (!name.is_empty() && name.chars().all(word)).then(|| name.to_ascii_lowercase())
    })
}

/// Headers of a proxy in front that say how a visitor came to it, with what
/// they say for HTTPS and for plain HTTP.
const PROXY: &[(&str, &str, &str)] = &[
    ("x-forwarded-proto", "https", "http"),
    ("x-forwarded-protocol", "https", "http"),
    ("x-forwarded-scheme", "https", "http"),
    ("x-scheme", "https", "http"),
    ("x-url-scheme", "https", "http"),
    ("cloudfront-forwarded-proto", "https", "http"),
    (
        "cf-visitor",
        r#"{"scheme":"https"}"#,
        r#"{"scheme":"http"}"#,
    ),
    ("x-forwarded-ssl", "on", "off"),
    ("front-end-https", "on", "off"),
    ("x-forwarded-port", "443", "80"),
];

/// The row of [`PROXY`] that the variable `name` is about.
fn of_a_proxy(name: &str) -> Option<&'static (&'static str, &'static str, &'static str)> {
    let header = name.strip_prefix("http_")?;
    let same = |h: &str| {
        let bytes = h.bytes().map(|b| if b == b'-' { b'_' } else { b });
        bytes.eq(header.bytes())
    };
    PROXY.iter().find(|(h, ..)| same(h))
}

fn header_of(name: &str) -> Option<&'static str> {
    of_a_proxy(name).map(|(header, ..)| *header)
}

/// Whether the variable is a header that no browser sends and that is not
/// known here: a proxy in front may say by it how a visitor came.
fn may_be_of_a_proxy(name: &str) -> bool {
    const BROWSERS: &[&str] = &[
        "accept",
        "authorization",
        "connection",
        "content_",
        "cookie",
        "host",
        "if_",
        "origin",
        "range",
        "referer",
        "sec_",
        "upgrade",
        "user_agent",
        "x_requested_with",
    ];
    let header = name.strip_prefix("http_");
    header.is_some_and(|h| !BROWSERS.iter().any(|b| h.starts_with(b))) && header_of(name).is_none()
}

/// What a condition looks for in a header.
#[derive(Debug, Clone, PartialEq)]
enum Sought {
    /// This text and no other.
    Text(String),
    /// This expression, as the gateway writes it.
    Like(String),
}

impl Sought {
    /// What an `if`, or an expression in a `map`, looks for.
    fn expression(op: &str, x: &str) -> Self {
        let word = |b: u8| match b {
            b'0'..=b'9' | b'-' | b'_' => true,
            _ => b.is_ascii_alphabetic() && !op.ends_with('*'),
        };
        let text = x.strip_prefix('^').and_then(|x| x.strip_suffix('$'));
        match text.filter(|t| t.bytes().all(word)) {
            Some(text) => Self::Text(text.to_owned()),
            None => Self::Like(of_gateway(op, x)),
        }
    }

    /// What a text in a `map` looks for: letters count in either case there.
    fn key(text: &str) -> Self {
        if !text.bytes().any(|b| b.is_ascii_alphabetic()) {
            return Self::Text(text.to_owned());
        }
        Self::Like(format!("(?i)^{}$", quoted(text)))
    }
}

/// An expression of NGINX as the gateway writes it.
fn of_gateway(op: &str, x: &str) -> String {
    let any_case = if op.ends_with('*') { "(?i)" } else { "" };
    format!("{any_case}{x}")
}

/// A header of [`PROXY`] that conditions ask about.
#[derive(Debug)]
struct Asked {
    header: &'static str,
    https: &'static str,
    http: &'static str,
    /// The values that are told apart: these two, and those that conditions
    /// compare it with.
    values: Vec<String>,
    /// What they look for in it besides, and the text where it is one in
    /// letters of either case.
    expressions: Vec<(String, Option<String>)>,
}

impl Asked {
    /// Adds what a condition looks for, unless there is much already or it is
    /// none that a route can ask for: what it says of a header with none of
    /// the values is then not known.
    fn add(&mut self, sought: Sought, imp: &mut Import) {
        const MOST: usize = 6;
        const MOST_EXPRESSIONS: usize = 4;
        let plain = |b: u8| (0x20..0x7f).contains(&b) && b != b'$';
        match sought {
            Sought::Text(text) => {
                let new = !text.is_empty() && !self.values.contains(&text);
                if new && self.values.len() < MOST && text.len() <= 256 && text.bytes().all(plain) {
                    self.values.push(text);
                }
            }
            Sought::Like(x) => {
                let new = self.expressions.iter().all(|(had, _)| *had != x);
                let room = new && self.expressions.len() < MOST_EXPRESSIONS;
                let Some(in_nothing) = has_in_it(&x, "", imp).filter(|_| room) else {
                    return;
                };
                // A header may be there with nothing in it: that is as if it
                // was not, and no other answer may come from the expression.
                if in_nothing && !self.values.iter().any(String::is_empty) {
                    self.values.push(String::new());
                }
                let text = (x.strip_prefix("(?i)^")).and_then(|x| x.strip_suffix('$'));
                let text = text.filter(|t| quoted(t) == *t).map(str::to_owned);
                // Of one text more is known than of many: those come first.
                let texts = self.expressions.iter().filter(|(_, t)| t.is_some());
                let place = match text {
                    Some(_) => texts.count(),
                    None => self.expressions.len(),
                };
                self.expressions.insert(place, (x, text));
            }
        }
    }

    /// Whether what is `sought` is what `header` has.
    fn finds(&self, sought: &Sought, header: &Header) -> Option<bool> {
        match (sought, &header.has) {
            (Sought::Text(text), Has::Text(has)) => Some(text == has),
            (Sought::Text(text), _) => {
                (text.is_empty() || self.values.contains(text)).then_some(false)
            }
            (Sought::Like(x), _) => {
                let place = self.expressions.iter().position(|(of, _)| of == x)?;
                header.found[place]
            }
        }
    }

    /// The header as all who have it may have it: what says less first.
    fn each(&self, imp: &mut Import) -> Vec<Header> {
        let with = |has: Has, found: Vec<Option<bool>>| Header {
            name: self.header,
            has,
            found,
        };
        let all = &self.expressions;
        let mut out = Vec::new();
        // Nobody has another one where an expression finds every value.
        if all.iter().all(|(x, _)| x != ANY) {
            out.push(with(Has::Other, vec![Some(false); all.len()]));
        }
        for (n, (x, text)) in all.iter().enumerate().rev() {
            let found = all.iter().enumerate().map(|(i, (other, _))| {
                let text = text.as_ref().filter(|_| other.starts_with("(?i)"));
                match i.cmp(&n) {
                    Ordering::Less => Some(false),
                    Ordering::Equal => Some(true),
                    // Of one text it is known.
                    Ordering::Greater => has_in_it(other, text?, imp),
                }
            });
            out.push(with(Has::Like(x.clone()), found.collect()));
        }
        for v in &self.values {
            let found = all.iter().map(|(x, _)| has_in_it(x, v, imp)).collect();
            out.push(with(Has::Text(v.clone()), found));
        }
        out
    }
}

/// Whether the expression `x` is found in `text`; `None` if it is none here.
fn has_in_it(x: &str, text: &str, imp: &mut Import) -> Option<bool> {
    Some(imp.value_regex(x).ok()?.is_value(text.as_bytes()))
}

/// Most kinds of requests that the headers of a proxy make.
const MAX_KINDS: usize = 128;

/// The headers of a proxy among the variables `names` that conditions of
/// `body` ask about. One that would make too many kinds is left out: what
/// it says is then not known.
fn asked_of_a_proxy(
    body: &[Directive],
    names: &BTreeSet<&str>,
    maps: &Maps,
    imp: &mut Import,
) -> Vec<Asked> {
    let mut given = Vec::new();
    copies(body, &mut given);
    let maps: Vec<(&str, &Directive)> = (names.iter())
        .filter_map(|n| Some((*n, maps.maps.get(*n)?)))
        .collect();
    for (name, map) in &maps {
        let values = map.block.iter().flatten().filter_map(|d| d.args.first());
        given.extend(values.filter_map(|v| Some((*name, alone(v)?))));
    }
    let (mut out, mut kinds) = (Vec::new(), 1);
    for &(header, https, http) in PROXY {
        let own = names.iter().filter(|v| header_of(v) == Some(header));
        let mut same: HashSet<&str> = own.copied().collect();
        if same.is_empty() {
            continue;
        }
        // Those that have it from one that has it.
        for _ in 0..STEPS {
            imp.charge(given.len() / 16);
            let more = given.iter().filter(|(_, from)| same.contains(from));
            let more: Vec<&str> = more.map(|(to, _)| *to).collect();
            let had = same.len();
            same.extend(more);
            if same.len() == had {
                break;
            }
        }
        let mut asked = Asked {
            header,
            https,
            http,
            values: vec![https.to_owned(), http.to_owned()],
            expressions: Vec::new(),
        };
        compared_with(body, &same, &mut asked, imp);
        for (_, map) in &maps {
            let from = map.args.first().and_then(|from| alone(from));
            if from.is_some_and(|from| same.contains(from)) {
                keys(map, &mut asked, imp);
            }
        }
        // Each of them, another one, and none.
        let more = |a: &Asked| kinds * (a.values.len() + a.expressions.len() + 2);
        if more(&asked) > MAX_KINDS {
            asked.values.truncate(2);
            asked.expressions.clear();
        }
        if more(&asked) <= MAX_KINDS {
            kinds = more(&asked);
            out.push(asked);
        }
    }
    out
}

/// Adds the variables that `set` gives the value of another as it is, with
/// that one.
fn copies<'a>(block: &'a [Directive], out: &mut Vec<(&'a str, &'a str)>) {
    for d in block {
        if let ("set", [_, from]) = (d.name.as_str(), d.args.as_slice()) {
            out.extend(sets(d).zip(alone(from)));
        }
        copies(d.block.as_deref().unwrap_or_default(), out);
    }
}

/// Adds what conditions in `block` look for in the variables `names`.
fn compared_with(block: &[Directive], names: &HashSet<&str>, out: &mut Asked, imp: &mut Import) {
    for d in block {
        let asks = condition(d).filter(|(name, ..)| d.name == "if" && names.contains(name));
        match asks {
            // Alone it asks for more than nothing and 0.
            Some((_, "", _)) => out.add(Sought::Text("0".to_owned()), imp),
            Some((_, "=" | "!=", text)) => out.add(Sought::Text(text.to_owned()), imp),
            Some((_, op, x)) if op.contains('~') => out.add(Sought::expression(op, x), imp),
            _ => {}
        }
        compared_with(d.block.as_deref().unwrap_or_default(), names, out, imp);
    }
}

/// Adds what the lines of a `map` look for: its texts come first there,
/// wherever they stand.
fn keys(map: &Directive, out: &mut Asked, imp: &mut Import) {
    let lines = map.block.as_deref().unwrap_or_default();
    if !imp.charge(lines.len() / 16) || lines.iter().any(|d| is_one_of_many(&d.name)) {
        return;
    }
    let (expressions, texts): (Vec<_>, Vec<_>) = (lines.iter().map(|d| d.name.as_str()))
        .filter(|name| !is_word(name))
        .partition(|name| name.starts_with('~'));
    for text in texts {
        out.add(Sought::key(text_of(text)), imp);
    }
    for (op, x) in expressions.into_iter().filter_map(expression_of) {
        out.add(Sought::expression(op, x), imp);
    }
}

/// How closely headers say which requests they are of.
fn closeness(headers: &[Header]) -> (usize, usize, usize) {
    let exact = headers.iter().filter(|h| matches!(h.has, Has::Text(_)));
    // Of two expressions the first counts.
    let like = headers
        .iter()
        .filter_map(|h| Some(h.found.len() - h.like()?));
    (headers.len(), exact.count(), like.sum())
}

impl Header {
    /// The place of the expression it is told by.
    fn like(&self) -> Option<usize> {
        let first = self.found.iter().position(|f| *f == Some(true));
        first.filter(|_| matches!(self.has, Has::Like(_)))
    }
}

/// All headers that requests may have of those that are asked about: none
/// first, then what says less before what says more.
fn may_have(asked: &[Asked], imp: &mut Import) -> Vec<Vec<Header>> {
    let mut all: Vec<Vec<Header>> = vec![Vec::new()];
    for a in asked {
        let each = a.each(imp);
        let with: Vec<_> = (all.iter())
            .flat_map(|h| (each.iter()).map(|one| [&h[..], std::slice::from_ref(one)].concat()))
            .collect();
        all.extend(with);
    }
    all.sort_by_key(|h| closeness(h));
    all
}

/// Whether requests with the headers `sent` have what `headers` ask for;
/// `None` where only some of them have.
fn fits(headers: &[Header], sent: &[Header]) -> Option<bool> {
    let has = |h: &Header| {
        let Some(of) = sent.iter().find(|s| s.name == h.name) else {
            return Some(false);
        };
        match &h.has {
            Has::Text(_) => Some(h.has == of.has),
            Has::Like(_) => of.found[h.like()?],
            Has::Other => Some(true),
        }
    };
    let mut all = Some(true);
    for h in headers {
        match has(h) {
            Some(true) => {}
            Some(false) => return Some(false),
            None => all = None,
        }
    }
    all
}

/// What is known of a variable's value.
enum Known<'a> {
    Text(String),
    /// It is what this header has, and that is none of the texts that
    /// conditions name.
    Of(&'a Header),
}

/// How a request came: the variables that say so, and those set on the way.
#[derive(Clone)]
struct Vars<'a> {
    came: Came<'a>,
    /// The headers of a proxy in front that they have, of those `asked`
    /// about: they have no other of these.
    by: &'a [Header],
    asked: &'a [Asked],
    /// The conditions that send to HTTPS even those who have it by all that
    /// is `asked` about, once they were found for such a visitor.
    always: &'a RefCell<Vec<Directive>>,
    /// This is that visitor.
    learns: bool,
    /// `None` for the names of a wildcard.
    host: Option<&'a str>,
    /// The server's names.
    names: &'a [String],
    /// Its conditions ask about a header that [`may_be_of_a_proxy`].
    strange: bool,
    maps: &'a Maps,
    /// What `set` gave them, with variables of the request left in: a few
    /// values where a condition may have set one, none where nobody knows.
    set: HashMap<String, Vec<String>>,
    /// Those that were set after a line by which some may have left the
    /// scope; `None` before there is such a line.
    late: Option<BTreeSet<String>>,
}

/// Longest value of a variable that is followed: all that it may have
/// together.
const MAX_TEXT: usize = 1024;

/// Most values of a variable that are followed.
const MAX_VALUES: usize = 8;

/// How many variables a value may be made of, each by the one before.
const STEPS: usize = 8;

/// The name of the variable `after` a `$`, and what comes behind it.
fn variable(after: &str) -> (&str, &str) {
    if let Some((name, tail)) = after.strip_prefix('{').and_then(|a| a.split_once('}')) {
        return (name, tail);
    }
    let end = match after.bytes().next() {
        Some(b'0'..=b'9') => 1,
        _ => after
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(after.len()),
    };
    after.split_at(end)
}

/// Names of the variables in `text`.
fn variables(text: &str) -> impl Iterator<Item = &str> {
    text.split('$').skip(1).map(|v| variable(v).0)
}

/// Whether `text` is nothing but variables, or empty.
pub(super) fn only_variables(text: &str) -> bool {
    replaced(text, |_| Some(String::new())).0.is_empty()
}

/// The variable that `text` is, with nothing before or behind it.
fn alone(text: &str) -> Option<&str> {
    match variable(text.strip_prefix('$')?) {
        (name, "") if !name.is_empty() => Some(name),
        _ => None,
    }
}

/// `text` with each variable replaced by what `value` says; those it does
/// not know stay, and what would make it longer than [`MAX_TEXT`]. The
/// second is whether all were replaced.
fn replaced(text: &str, mut value: impl FnMut(&str) -> Option<String>) -> (String, bool) {
    let (mut out, mut all, mut rest) = (String::new(), true, text);
    while let Some((before, after)) = rest.split_once('$') {
        out.push_str(before);
        let (name, tail) = variable(after);
        let fits = |v: &String| !name.is_empty() && out.len() + v.len() <= MAX_TEXT;
        match value(name).filter(fits) {
            Some(v) => out.push_str(&v),
            None => {
                all &= name.is_empty();
                out.push('$');
                out.push_str(&after[..after.len() - tail.len()]);
            }
        }
        rest = tail;
    }
    out.push_str(rest);
    (out, all)
}

impl Vars<'_> {
    /// What is known of a variable in requests with the headers `by`.
    /// `steps`: how many more it may be made of.
    fn value<'b>(
        &self,
        name: &str,
        by: &'b [Header],
        steps: usize,
        imp: &mut Import,
    ) -> Option<Known<'b>> {
        let steps = steps.checked_sub(1).filter(|_| imp.spend())?;
        if self.maps.others.contains(name) {
            return None;
        }
        if let Some(set) = self.set.get(name) {
            let [one] = set.as_slice() else { return None };
            return self.resolved(one, by, steps, imp);
        }
        if let Some(map) = self.maps.maps.get(name) {
            return self.mapped(map, by, steps, imp);
        }
        if let Some(header) = header_of(name) {
            let known = self.asked.iter().any(|a| a.header == header);
            return match by.iter().find(|h| h.name == header) {
                Some(h) => Some(match &h.has {
                    Has::Text(text) => Known::Text(text.clone()),
                    _ => Known::Of(h),
                }),
                None => known.then(|| Known::Text(String::new())),
            };
        }
        let https = self.came.https;
        Some(Known::Text(match name {
            "scheme" => if https { "https" } else { "http" }.to_owned(),
            "https" => if https { "on" } else { "" }.to_owned(),
            "server_port" => self.came.port?.to_owned(),
            "host" | "http_host" => self.host?.to_owned(),
            _ if name.starts_with("ssl_") && !https => String::new(),
            _ => return None,
        }))
    }

    fn resolved<'b>(
        &self,
        text: &str,
        by: &'b [Header],
        steps: usize,
        imp: &mut Import,
    ) -> Option<Known<'b>> {
        if let Some(name) = alone(text) {
            return self.value(name, by, steps, imp);
        }
        let mut known = true;
        let (out, all) = replaced(text, |name| {
            let value = known.then(|| self.value(name, by, steps, imp)).flatten();
            let text = match value {
                Some(Known::Text(text)) => Some(text),
                _ => None,
            };
            known = text.is_some();
            text
        });
        (all && out.len() <= MAX_TEXT).then_some(Known::Text(out))
    }

    /// What a `map` makes of it.
    fn mapped<'b>(
        &self,
        map: &Directive,
        by: &'b [Header],
        steps: usize,
        imp: &mut Import,
    ) -> Option<Known<'b>> {
        let from = self.resolved(map.args.first()?, by, steps, imp)?;
        let lines = map.block.as_deref()?;
        if !imp.charge(lines.len() / 16) || lines.iter().any(|d| is_one_of_many(&d.name)) {
            return None;
        }
        let (expressions, texts): (Vec<_>, Vec<_>) = (lines.iter())
            .filter(|d| !is_word(&d.name))
            .partition(|d| d.name.starts_with('~'));
        let mut line = None;
        // A text that is the same comes first, wherever it stands.
        for d in texts {
            let same = match &from {
                Known::Text(from) => text_of(&d.name).eq_ignore_ascii_case(from),
                Known::Of(h) => self.finds(&Sought::key(text_of(&d.name)), h)?,
            };
            if same {
                line = Some(d);
                break;
            }
        }
        for d in expressions {
            let Some((op, x)) = expression_of(&d.name).filter(|_| line.is_none()) else {
                break;
            };
            let found = match &from {
                // In nothing none is looked for.
                Known::Text(from) => !from.is_empty() && found(op, x, from, imp)?,
                Known::Of(h) => self.finds(&Sought::expression(op, x), h)?,
            };
            line = found.then_some(d);
        }
        match line.or(lines.iter().find(|d| d.name == "default")) {
            Some(d) => self.resolved(d.args.first()?, by, steps, imp),
            None => Some(Known::Text(String::new())),
        }
    }

    /// Whether two values are the same.
    fn same(&self, one: &Known<'_>, other: &Known<'_>) -> Option<bool> {
        match (one, other) {
            (Known::Text(one), Known::Text(other)) => Some(one == other),
            (Known::Text(text), Known::Of(header)) | (Known::Of(header), Known::Text(text)) => {
                self.finds(&Sought::Text(text.clone()), header)
            }
            (Known::Of(one), Known::Of(other)) => (one.name == other.name).then_some(true),
        }
    }

    /// Whether what is `sought` is found in `header`.
    fn finds(&self, sought: &Sought, header: &Header) -> Option<bool> {
        let asked = self.asked.iter().find(|a| a.header == header.name)?;
        asked.finds(sought, header)
    }

    /// Whether they have HTTPS, as far as anybody says.
    fn have_https(&self) -> bool {
        let say = |text: fn(&Asked) -> &str| self.asked.iter().any(|a| self.says(a, text(a)));
        say(|a| a.https) || self.came.https && !say(|a| a.http)
    }

    /// Whether the header that is `asked` about has this text.
    fn says(&self, asked: &Asked, text: &str) -> bool {
        let has = |h: &Header| matches!(&h.has, Has::Text(t) if t == text);
        self.by.iter().any(|h| h.name == asked.header && has(h))
    }

    /// Takes a line that sets a variable.
    fn note(&mut self, d: &Directive, imp: &mut Import) {
        if let Some(name) = sets(d) {
            self.change(name, self.given(name, d), imp);
        }
    }

    /// Takes the lines of an `if` that count for some requests only: what
    /// they set may have the value it had, too.
    fn may_note(&mut self, inside: &[Directive], imp: &mut Import) {
        for d in inside {
            self.run_script(d);
            if d.name == "rewrite" {
                self.name_groups(d.args.first().map_or("", String::as_str), imp);
            }
            let Some(name) = sets(d) else { continue };
            let mut values = self.given(name, d);
            match self.set.get(name) {
                Some(had) if !had.is_empty() && !values.is_empty() => {
                    values.extend_from_slice(had);
                }
                _ => values.clear(),
            }
            self.change(name, values, imp);
        }
    }

    /// The values that a line may give the variable `name`: it may be made
    /// of any that it has now.
    fn given(&self, name: &str, d: &Directive) -> Vec<String> {
        let ("set", [_, new]) = (d.name.as_str(), d.args.as_slice()) else {
            return Vec::new();
        };
        match self.set.get(name).map(Vec::as_slice) {
            Some(had @ [_, _, ..]) => {
                let of = |v: &String| {
                    let one = |n: &str| (n == name).then(|| v.clone()).or_else(|| self.known(n));
                    replaced(new, one).0
                };
                had.iter().map(of).collect()
            }
            _ => vec![self.with_set(new, false)],
        }
    }

    /// `name` has one of `values` from now on; without any, nobody knows
    /// what it has. What was made of its value before, where that was not
    /// known, stays unknown.
    fn change(&mut self, name: &str, mut values: Vec<String>, imp: &mut Import) {
        let of_it = |text: &String| variables(text).any(|v| v == name);
        imp.charge(self.set.len() / 16);
        for v in self.set.values_mut() {
            if v.iter().any(of_it) {
                v.clear();
            }
        }
        values.sort_unstable();
        values.dedup();
        let long = values.iter().map(String::len).sum::<usize>() > MAX_TEXT;
        if long
            || values.len() > MAX_VALUES
            || values.iter().any(of_it)
            || self.maps.others.contains(name)
        {
            values.clear();
        }
        self.set.insert(name.to_owned(), values);
        if let Some(late) = &mut self.late {
            late.insert(name.to_owned());
        }
    }

    /// Nobody knows any more what `set` gave before a line that runs a
    /// script.
    fn run_script(&mut self, d: &Directive) {
        if self.maps.runs_script(d) {
            self.set.values_mut().for_each(Vec::clear);
        }
    }

    /// What the expression `x` found has names from now on.
    fn name_groups(&mut self, x: &str, imp: &mut Import) {
        for name in groups(x) {
            self.change(&name, Vec::new(), imp);
        }
    }

    /// From now on lines may not be run, as some requests are already in a
    /// location.
    fn may_leave(&mut self) {
        self.late.get_or_insert_default();
    }

    /// An expression that was looked for gives `$1` another meaning.
    fn forget_found(&mut self) {
        self.set
            .retain(|name, _| !name.starts_with(|c: char| c.is_ascii_digit()));
    }

    /// What `set` gave a variable, where that is one value.
    fn known(&self, name: &str) -> Option<String> {
        match self.set.get(name)?.as_slice() {
            [one] => Some(one.clone()),
            _ => None,
        }
    }

    /// `text` with the variables that were set before it. `$1` in a
    /// `rewrite` is its own expression's.
    fn with_set(&self, text: &str, of_rewrite: bool) -> String {
        let one = |name: &str| {
            let own = of_rewrite && name.starts_with(|c: char| c.is_ascii_digit());
            self.known(name).filter(|_| !own)
        };
        replaced(text, one).0
    }

    /// A `return` or `rewrite` with what was set before it.
    fn written(&self, d: &Directive) -> Directive {
        let rewrite = d.name == "rewrite";
        // Its expression is no text with variables.
        let args = (d.args.iter().enumerate()).map(|(i, a)| match rewrite && i == 0 {
            true => a.clone(),
            false => self.with_set(a, rewrite),
        });
        Directive {
            args: args.collect(),
            ..d.clone()
        }
    }
}

/// Words of a `map` that stand for more than is known here.
fn is_one_of_many(name: &str) -> bool {
    matches!(name, "include" | "hostnames")
}

/// Words of a `map` that are no values.
fn is_word(name: &str) -> bool {
    matches!(name, "volatile" | "default")
}

/// The expression that a line of a `map` looks for, if it does.
fn expression_of(name: &str) -> Option<(&str, &str)> {
    let x = name.strip_prefix('~')?;
    Some(match x.strip_prefix('*') {
        Some(x) => ("~*", x),
        None => ("~", x),
    })
}

/// The text that any other line looks for.
fn text_of(name: &str) -> &str {
    name.strip_prefix('\\').unwrap_or(name)
}

/// The variable a line sets.
fn sets(d: &Directive) -> Option<&str> {
    let by = d.name == "set" || d.name.starts_with("set_");
    let name = d.args.first()?.strip_prefix('$')?;
    (by && !name.is_empty()).then_some(name)
}

/// Whether `value` has what the expression `x` looks for (or, with `!`, has
/// not); `None` for an expression that is not one here.
fn found(op: &str, x: &str, value: &str, imp: &mut Import) -> Option<bool> {
    Some(has_in_it(&of_gateway(op, x), value, imp)? != op.starts_with('!'))
}

/// What `$1`, or the group's name, is after `value` was found by an
/// expression such as `^www\.(.*)$`.
fn captured(x: &str, value: &str) -> Option<(String, String)> {
    let (start, group) = x.strip_prefix('^')?.split_once('(')?;
    let group = group.strip_suffix('$').unwrap_or(group).strip_suffix(')')?;
    let named = group
        .strip_prefix("?<")
        .or_else(|| group.strip_prefix("?P<"));
    let (name, inside) = match named {
        Some(g) => g.split_once('>')?,
        None => ("1", group),
    };
    let start = start.replace("\\.", ".").to_ascii_lowercase();
    let literal = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-');
    if !matches!(inside, ".*" | ".+") || !start.bytes().all(literal) {
        return None;
    }
    let rest = value.strip_prefix(&start)?;
    Some((name.to_ascii_lowercase(), rest.to_owned()))
}

/// The condition of an `if` as `(variable, comparison, text)`.
pub(super) fn condition(d: &Directive) -> Option<(&str, &str, &str)> {
    let mut words: Vec<&str> = d.args.iter().map(String::as_str).collect();
    let first = words.first_mut()?;
    *first = first.strip_prefix('(')?;
    if first.is_empty() {
        words.remove(0);
    }
    let last = words.last_mut()?;
    *last = last.strip_suffix(')')?;
    if last.is_empty() && words.len() > 1 {
        words.pop();
    }
    let (name, op, value) = match words.as_slice() {
        [name] => (*name, "", ""),
        [name, op, value] => (*name, *op, *value),
        _ => return None,
    };
    Some((alone(name)?, op, value))
}

/// Whether the condition of an `if` is true, and what its expression found.
type Held = (bool, Option<(String, String)>);

/// Whether the `if` around `inside` counts for requests with the headers
/// `by`; `None` where that depends on more than is known.
fn holds(
    d: &Directive,
    inside: &[Directive],
    vars: &Vars<'_>,
    by: &[Header],
    imp: &mut Import,
) -> Option<Held> {
    let held = holds_with(d, vars, by, imp);
    let away = || inside.iter().any(|s| to_https(s, vars));
    if !vars.came.https || vars.asked.is_empty() || matches!(held, Some((false, _))) || !away() {
        return held;
    }
    // To be sent there again would never end for those of whom nobody says
    // that they came by plain HTTP. What says neither is as nothing.
    let says = |h: &&Header| match &h.has {
        Has::Text(text) => !text.is_empty(),
        Has::Like(_) => true,
        Has::Other => false,
    };
    let says: Vec<_> = by.iter().filter(says).cloned().collect();
    let held = match says.len() < by.len() {
        true => holds_with(d, vars, &says, imp),
        false => held,
    };
    held.filter(|h| h.0 && (!says.is_empty() || vars.always.borrow().contains(d)))
}

fn holds_with(d: &Directive, vars: &Vars<'_>, by: &[Header], imp: &mut Import) -> Option<Held> {
    let (name, op, text) = condition(d)?;
    if name == "ssl_protocol" && vars.came.https && text.is_empty() {
        // Whichever it is, there is one.
        return matches!(op, "" | "=" | "!=").then_some((op != "=", None));
    }
    let compared = |is: Known<'_>, imp: &mut Import| {
        let not = op.starts_with('!');
        let held = match (op, &is) {
            ("", Known::Text(is)) => !matches!(is.as_str(), "" | "0"),
            ("", Known::Of(header)) => !vars.finds(&Sought::Text("0".to_owned()), header)?,
            ("=" | "!=", _) => {
                let text = vars.resolved(text, by, STEPS, imp)?;
                vars.same(&is, &text)? != not
            }
            ("~" | "~*" | "!~" | "!~*", Known::Text(is)) => {
                let held = found(op, text, is, imp)?;
                return Some((held, captured(text, is).filter(|_| !not)));
            }
            ("~" | "~*" | "!~" | "!~*", Known::Of(header)) => {
                vars.finds(&Sought::expression(op, text), header)? != not
            }
            _ => return None,
        };
        Some((held, None))
    };
    if let Some([first, others @ ..]) = vars.set.get(name).map(Vec::as_slice)
        && !others.is_empty()
    {
        // What each of its values answers alike is the answer.
        let mut of = |v: &String| {
            let is = vars.resolved(v, by, STEPS, imp)?;
            Some(compared(is, imp)?.0)
        };
        let held = of(first)?;
        return (others.iter().all(|v| of(v) == Some(held))).then_some((held, None));
    }
    compared(vars.value(name, by, STEPS, imp)?, imp)
}

/// Whether a line sends visitors to HTTPS, under a name of the server's.
fn to_https(d: &Directive, vars: &Vars<'_>) -> bool {
    let url = match (d.name.as_str(), d.args.as_slice()) {
        ("return", [url]) => url,
        ("return", [code, url]) if code.starts_with('3') => url,
        ("rewrite", [_, url, ..]) => url,
        _ => return false,
    };
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if let Some(v) = rest.strip_prefix('$') {
        return matches!(variable(v).0, "host" | "http_host" | "server_name");
    }
    vars.names.iter().any(|n| {
        let after = rest.strip_prefix(n.as_str());
        after.is_some_and(|r| r.is_empty() || r.starts_with(['/', '$', '?', ':']))
    })
}

/// Whether it sends those who came by HTTPS to the address they asked for,
/// and all others to the same one by HTTPS.
pub(super) fn to_itself(d: &Directive) -> bool {
    let url = d.args.last().map_or("", String::as_str);
    [
        "https://$host$request_uri",
        "https://$http_host$request_uri",
    ]
    .contains(&url)
}

/// The lines of a scope as they count for the requests of `vars`.
/// `server`: they are the server's own, which come before those of any
/// location wherever they stand.
fn settled(
    block: &[Directive],
    server: bool,
    vars: &mut Vars<'_>,
    imp: &mut Import,
) -> Vec<Directive> {
    let before = vars.clone();
    let (mut out, mut instead) = (Vec::with_capacity(block.len()), Vec::new());
    followed(block, vars, imp, &mut out, &mut instead);
    // What an `if` answers with comes in place of what its scope does: of
    // two such lines the last counts.
    out.append(&mut instead);
    // A location inside another has nothing of what that one set.
    let mut known = if server { vars.clone() } else { before };
    known.forget_found();
    if server {
        // A request may have been in another location before, or in this one,
        // and have what that one set.
        let mut unknown = known.late.take().unwrap_or_default();
        let mut any = known.clone();
        let mut all = BTreeSet::new();
        written_in_locations(&out, None, &mut all, imp);
        any.set.values_mut().for_each(Vec::clear);
        any.set
            .extend(all.into_iter().map(|name| (name, Vec::new())));
        written_in_locations(&out, Some(&any), &mut unknown, imp);
        for name in unknown {
            known.change(&name, Vec::new(), imp);
        }
    }
    for d in out.iter_mut().filter(|d| d.name == "location") {
        if let Some(inside) = d.block.take() {
            imp.charge(known.set.len() / 16);
            let mut vars = known.clone();
            d.args.iter().for_each(|x| vars.name_groups(x, imp));
            d.block = Some(settled(&inside, false, &mut vars, imp));
        }
    }
    out
}

/// Adds the variables that the locations in `block` may write before they
/// hand on requests of which no more is known than `vars` says, or nothing.
/// Only a `rewrite` takes them to another location as they are: with an
/// error page or `try_files` the server's lines come first again.
fn written_in_locations(
    block: &[Directive],
    vars: Option<&Vars<'_>>,
    out: &mut BTreeSet<String>,
    imp: &mut Import,
) {
    for d in block.iter().filter(|d| d.name == "location") {
        let inside = d.block.as_deref().unwrap_or_default();
        if !handed_on(inside).is_empty() {
            out.extend(d.args.iter().flat_map(|x| groups(x)));
            written(inside, vars, out, imp);
        }
        written_in_locations(inside, vars, out, imp);
    }
}

/// Adds those that the lines of one scope may write.
fn written(
    block: &[Directive],
    vars: Option<&Vars<'_>>,
    out: &mut BTreeSet<String>,
    imp: &mut Import,
) {
    for d in block {
        out.extend(sets(d).map(str::to_owned));
        if let Some(v) = vars.filter(|v| v.maps.runs_script(d)) {
            // It may write any.
            imp.charge(v.set.len() / 16);
            out.extend(v.set.keys().cloned());
        }
        if matches!(d.name.as_str(), "if" | "rewrite") {
            out.extend(d.args.iter().flat_map(|x| groups(x)));
        }
        if let ("if", Some(inside)) = (d.name.as_str(), &d.block) {
            let held = vars.and_then(|v| holds(d, inside, v, v.by, imp));
            if !matches!(held, Some((false, _))) {
                written(inside, vars, out, imp);
            }
        }
    }
}

/// Whether some requests may go on to a location from this line.
fn may_leave(d: &Directive) -> bool {
    let flag = d.args.last().map(String::as_str);
    d.name == "break" || d.name == "rewrite" && matches!(flag, Some("last" | "break"))
}

/// Whether NGINX runs a line in its place, one after the other.
fn in_order(d: &Directive) -> bool {
    matches!(d.name.as_str(), "return" | "rewrite" | "if" | "break") || sets(d).is_some()
}

/// Puts what counts of `block` into `out` and `instead`; `false` once
/// nothing that comes later in the scope is run any more.
fn followed(
    block: &[Directive],
    vars: &mut Vars<'_>,
    imp: &mut Import,
    out: &mut Vec<Directive>,
    instead: &mut Vec<Directive>,
) -> bool {
    let mut goes_on = true;
    for d in block {
        if !goes_on && in_order(d) {
            continue;
        }
        vars.run_script(d);
        match (d.name.as_str(), &d.block) {
            ("break", _) => goes_on = false,
            ("return" | "rewrite", _) => {
                goes_on = d.name == "rewrite";
                if goes_on {
                    vars.name_groups(d.args.first().map_or("", String::as_str), imp);
                }
                out.push(vars.written(d));
                vars.forget_found();
                if may_leave(d) {
                    vars.may_leave();
                }
            }
            ("if", Some(inside)) => {
                let held = holds(d, inside, vars, vars.by, imp);
                if vars.learns
                    && matches!(held, Some((true, _)))
                    && inside.iter().any(|s| to_https(s, vars))
                {
                    vars.always.borrow_mut().push(d.clone());
                }
                let (_, op, x) = condition(d).unwrap_or_default();
                let finds = held.as_ref().is_none_or(|h| h.0 != op.starts_with('!'));
                if finds && op.contains('~') {
                    vars.name_groups(x, imp);
                }
                match held {
                    Some((false, _)) => {}
                    Some((true, found)) => {
                        vars.forget_found();
                        if let Some((name, value)) = found {
                            vars.change(&name, vec![value], imp);
                        }
                        let (mut first, mut rest) = (Vec::new(), Vec::new());
                        goes_on = followed(inside, vars, imp, &mut first, &mut rest);
                        for s in first.into_iter().chain(rest) {
                            let to = if in_order(&s) {
                                &mut *out
                            } else {
                                &mut *instead
                            };
                            to.push(s);
                        }
                    }
                    None => {
                        vars.may_note(inside, imp);
                        vars.forget_found();
                        if inside.iter().any(may_leave) {
                            vars.may_leave();
                        }
                        match inside.iter().find(|s| to_https(s, vars)) {
                            Some(away) if !vars.have_https() => {
                                let reason = if vars.asked.is_empty() {
                                    "it sends visitors of plain HTTP to HTTPS, and which of them is not known here: all of them are sent there"
                                } else {
                                    "it sends visitors of plain HTTP to HTTPS, and which of them is not known here: all of them are sent there but those of whom a proxy in front says that they came by HTTPS"
                                };
                                imp.skip(at(d), text(d), reason);
                                out.push(vars.written(away));
                                goes_on = away.name == "rewrite";
                            }
                            // To where they are: true for nobody, or no visit
                            // would come to an end.
                            Some(away) if to_itself(away) => {
                                let like = |h: &Header| matches!(h.has, Has::Like(_));
                                if vars.came.https && (vars.strange || vars.by.iter().any(like)) {
                                    imp.skip(
                                        at(d),
                                        text(d),
                                        "nobody who comes by HTTPS is sent there again: if a proxy in front says by a header who came to it by plain HTTP, let that proxy send them to HTTPS",
                                    );
                                }
                            }
                            _ => out.push(d.clone()),
                        }
                    }
                }
            }
            _ => {
                vars.note(d, imp);
                out.push(d.clone());
            }
        }
    }
    goes_on
}

/// Whether two scopes are converted to the same, wherever they stand.
pub(super) fn same(a: &[Directive], b: &[Directive]) -> bool {
    // What only sets variables was followed; nobody else looks at them.
    fn counts(d: &&Directive) -> bool {
        match (d.name.as_str(), &d.block) {
            ("set", _) => false,
            ("if", Some(b)) => b.iter().any(|d| counts(&d)),
            _ => true,
        }
    }
    if std::ptr::eq(a, b) {
        return true;
    }
    let (mut a, mut b) = (a.iter().filter(counts), b.iter().filter(counts));
    loop {
        let (a, b) = match (a.next(), b.next()) {
            (None, None) => return true,
            (Some(a), Some(b)) => (a, b),
            _ => return false,
        };
        let inside = match (&a.block, &b.block) {
            _ if a.name != b.name || a.args != b.args => false,
            (Some(a), Some(b)) => same(a, b),
            (None, None) => true,
            _ => false,
        };
        if !inside {
            return false;
        }
    }
}

/// How many lines a scope has, with those in it.
fn lines(block: &[Directive]) -> usize {
    let nested = |d: &Directive| d.block.as_deref().map_or(0, lines);
    block.iter().map(|d| 1 + nested(d)).sum()
}

fn has_conditions(block: &[Directive]) -> bool {
    let mut nested = block.iter().filter_map(|d| Some((d, d.block.as_ref()?)));
    nested.any(|(d, b)| d.name == "if" || has_conditions(b))
}

/// The variables that the conditions of a scope may depend on, by themselves
/// or through a `map`.
fn asked_for<'a>(block: &'a [Directive], maps: &'a Maps, out: &mut BTreeSet<&'a str>) {
    for d in block {
        if matches!(d.name.as_str(), "if" | "set") {
            let mut left: Vec<&str> = d.args.iter().map(String::as_str).collect();
            while let Some(text) = left.pop() {
                for name in variables(text) {
                    if out.insert(name)
                        && let Some(map) = maps.maps.get(name)
                    {
                        left.extend(made_of(map));
                    }
                }
            }
        }
        if let Some(b) = &d.block {
            asked_for(b, maps, out);
        }
    }
}

/// The lines of a server for each kind of request it treats alike, of those
/// that come by one scheme. Those with a header come first.
pub(super) fn told_apart<'a>(
    body: &'a [Directive],
    hosts: &[String],
    came: Came<'_>,
    maps: &Maps,
    imp: &mut Import,
) -> Vec<(Kind, Cow<'a, [Directive]>)> {
    if !has_conditions(body) {
        let all = Kind {
            hosts: hosts.to_vec(),
            forwarded: None,
        };
        return vec![(all, Cow::Borrowed(body))];
    }
    let cost = 1 + lines(body) / 8;
    let mut names = BTreeSet::new();
    asked_for(body, maps, &mut names);
    let asked = asked_of_a_proxy(body, &names, maps, imp);
    let strange = names.iter().any(|v| may_be_of_a_proxy(v));
    let may_have = may_have(&asked, imp);
    // One of whom all that is asked about says HTTPS.
    let https = |h: &Header| {
        let of = |a: &Asked| a.header == h.name && h.has == Has::Text(a.https.to_owned());
        asked.iter().any(of)
    };
    let all_https = may_have
        .iter()
        .find(|by| by.len() == asked.len() && by.iter().all(https))
        .filter(|_| came.https && !asked.is_empty());
    let mut out: Vec<(Kind, Cow<'a, [Directive]>)> = Vec::new();
    let mut read = |of: &[String], host: Option<&str>| {
        let always = RefCell::default();
        let of_all = Vars {
            came,
            by: &[],
            asked: &asked,
            always: &always,
            learns: false,
            host,
            names: hosts,
            strange,
            maps,
            set: HashMap::new(),
            late: None,
        };
        if let Some(by) = all_https {
            if !imp.charge(cost) {
                return;
            }
            let said = imp.skipped.len();
            let mut vars = Vars {
                by,
                learns: true,
                ..of_all.clone()
            };
            settled(body, true, &mut vars, imp);
            imp.skipped.truncate(said);
        }
        let mut kept: Vec<(&[Header], Vec<Directive>)> = Vec::new();
        for by in &may_have {
            if !imp.charge(cost) {
                return;
            }
            let mut vars = Vars {
                by,
                ..of_all.clone()
            };
            let lines = settled(body, true, &mut vars, imp);
            imp.charge(kept.len() * lines.len() / 64);
            // What they would get if nothing was said of them.
            let mut others: Vec<_> = (kept.iter())
                .map(|(h, b)| (fits(h, by), closeness(h), b))
                .filter(|(fits, ..)| *fits != Some(false))
                .collect();
            let nearest = (others.iter().filter(|o| o.0 == Some(true)).map(|o| o.1)).max();
            others.retain(|o| Some(o.1) >= nearest);
            if others.is_empty() || !others.iter().all(|(.., b)| same(b, &lines)) {
                kept.push((by, lines));
            }
        }
        let ranks: BTreeSet<_> = kept.iter().map(|(h, _)| closeness(h)).collect();
        for (by, lines) in kept {
            let forwarded = (!by.is_empty()).then(|| Said {
                headers: by.to_vec(),
                rank: ranks.range(..closeness(by)).count() as i32,
            });
            imp.charge(out.len() * lines.len() / 64);
            let alike = |(k, b): &&mut (Kind, Cow<'_, [Directive]>)| {
                k.forwarded == forwarded && same(b, &lines)
            };
            if let Some((kind, _)) = out.iter_mut().find(alike) {
                kind.hosts.extend_from_slice(of);
            } else {
                let hosts = of.to_vec();
                out.push((Kind { hosts, forwarded }, Cow::Owned(lines)));
            }
        }
    };
    if names.contains("host") || names.contains("http_host") {
        for h in hosts {
            let name = super::plain_host(h);
            let known = Some(name.as_str()).filter(|h| !h.starts_with("*."));
            read(std::slice::from_ref(h), known);
        }
    } else {
        read(hosts, None);
    }
    let rank = |k: &Kind| k.forwarded.as_ref().map_or(0, |s| s.rank);
    out.sort_by_key(|(k, _)| std::cmp::Reverse(rank(k)));
    out
}

#[cfg(test)]
mod tests {
    use super::super::nginx::parse;
    use super::*;
    use ployrix_gateway_config::path_regex::PathRegex;

    const AWAY: &str = "return 301 https://$host$request_uri";

    fn maps_and_rest(text: &str) -> (Maps, Vec<Directive>) {
        let (list, rest): (Vec<_>, Vec<_>) = (parse(text).expect(text).into_iter())
            .partition(|d| d.name == "map" && d.block.is_some());
        let mut maps = Maps::default();
        list.iter().for_each(|d| maps.add(d));
        maps.follow_scripts();
        (maps, rest)
    }

    /// What is left of a scope, on one line.
    fn shown(block: &[Directive]) -> String {
        let one = |d: &Directive| {
            let block = d.block.as_deref().map(|b| format!("{{{}}}", shown(b)));
            let mut words = vec![d.name.clone()];
            words.extend(d.args.iter().cloned().chain(block));
            words.join(" ")
        };
        block.iter().map(one).collect::<Vec<_>>().join("; ")
    }

    /// Who comes: a visitor by HTTPS or by plain HTTP, and one whose HTTPS
    /// ends at a proxy in front.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum By {
        Https,
        Http,
        Proxy,
    }

    /// What `text` says for a request to `host` (`""`: to a name of a
    /// wildcard).
    fn told(text: &str, by: By, host: &str) -> String {
        let (maps, body) = maps_and_rest(text);
        let hosts = [if host.is_empty() { "*.s.test" } else { host }.to_owned()];
        let came = Came {
            https: by == By::Https,
            port: Some(if by == By::Https { "443" } else { "80" }),
        };
        let mut imp = Import::default();
        let kinds = told_apart(&body, &hosts, came, &maps, &mut imp);
        let sent = |name: &str| {
            let row = PROXY.iter().find(|(header, ..)| *header == name);
            row.filter(|_| by == By::Proxy).map(|(_, https, _)| *https)
        };
        // Those with a header come first.
        let found = kinds.iter().find(|(k, _)| {
            let said = k.forwarded.as_ref().map_or(&[][..], |s| &s.headers);
            said.iter().all(|h| match (&h.has, sent(h.name)) {
                (_, None) => false,
                (Has::Text(text), Some(sent)) => text == sent,
                (Has::Like(x), Some(sent)) => {
                    let x = PathRegex::for_value(x).expect(x);
                    x.is_value(sent.as_bytes())
                }
                (Has::Other, _) => true,
            })
        });
        shown(&found.expect("one kind").1)
    }

    #[test]
    fn what_a_condition_asks_is_answered_before_a_request_comes() {
        for asks in [
            "$scheme = http",
            "$scheme = \"http\"",
            "$scheme != https",
            "$scheme != \"https\"",
            "$scheme ~ ^http$",
            "$scheme !~ https",
            "$scheme ~* ^HTTP$",
            "${scheme} = http",
            "$https = \"\"",
            "$https != on",
            "$https != 'on'",
            "$server_port = 80",
            "$server_port != 443",
            "$server_port !~ 443",
            "$ssl_protocol = \"\"",
        ] {
            for text in [
                format!("if ({asks}) {{ {AWAY}; }}"),
                format!("if ( {asks} ) {{ {AWAY}; }}"),
            ] {
                assert_eq!(told(&text, By::Http, "s.test"), AWAY, "{text}");
                assert_eq!(told(&text, By::Https, "s.test"), "", "{text}");
                // (A proxy in front does not change what NGINX itself sees.)
                assert_eq!(told(&text, By::Proxy, "s.test"), AWAY, "{text}");
            }
        }
        let alone = "if ($https) { gzip on; }";
        assert_eq!(told(alone, By::Https, "s.test"), "gzip on");
        assert_eq!(told(alone, By::Http, "s.test"), "");
        // Which one it is stays open.
        let which = "if ($ssl_protocol = TLSv1.2) { return 403; }";
        assert!(told(which, By::Https, "s.test").starts_with("if"));
        assert_eq!(told(which, By::Http, "s.test"), "");
    }

    #[test]
    fn letter_case_does_not_count_in_names_of_variables() {
        let mut lines = parse(
            r#"location ~ ^/\$Meta(?<Id>X)$ { set $A "${Scheme}-$B$"; rewrite ^/\$A $Uri/$1; }
               if ($Host !~* ^W\$Foo) { return 301 https://$HOST/A; } map $X $Y { ~^\$A $B; $C D; }"#,
        )
        .expect("reads");
        lower_names(&mut lines);
        assert_eq!(
            shown(&lines),
            r"location ~ ^/\$Meta(?<Id>X)$ {set $a ${scheme}-$b$; rewrite ^/\$A $uri/$1}; if ($host !~* ^W\$Foo) {return 301 https://$host/A}; map $x $y {~^\$A $b; $C D}"
        );
        // The path of a location has no variables.
        let mut lines = parse(
            r"location /$Recycle.Bin/ { root /$A; location = /${Up} { } } location ^~ /$Up { }",
        )
        .expect("reads");
        lower_names(&mut lines);
        assert_eq!(
            shown(&lines),
            r"location /$Recycle.Bin/ {root /$a; location = /${Up} {}}; location ^~ /$Up {}"
        );
        let names = |x: &str| groups(x).collect::<Vec<_>>();
        assert_eq!(
            names(r"^(?<One>a)(?P<two>b)(?'three'c)(?i)(?:d)$"),
            ["one", "two", "three"]
        );
        assert_eq!(names(r"(?<=a)(?<!b)(?=c)(?P=d)(?P>e)(f)"), [""; 0]);
    }

    #[test]
    fn a_proxy_in_front_is_believed_when_it_says_https() {
        for asks in [
            "$http_x_forwarded_proto != \"https\"",
            "$http_x_forwarded_ssl != on",
            "$http_x_forwarded_port != 443",
            "$http_cf_visitor !~ https",
        ] {
            let text = format!("if ({asks}) {{ {AWAY}; }}");
            assert_eq!(told(&text, By::Http, "s.test"), AWAY, "{text}");
            assert_eq!(told(&text, By::Proxy, "s.test"), "", "{text}");
            // (By HTTPS it would never end.)
            assert_eq!(told(&text, By::Https, "s.test"), "", "{text}");
        }
        // Who does not come through the proxy is refused.
        for asks in [
            "$http_x_forwarded_proto = \"\"",
            "$http_x_forwarded_proto !~ http",
        ] {
            let text = format!("if ({asks}) {{ return 403; }}");
            assert_eq!(told(&text, By::Http, "s.test"), "return 403", "{text}");
            assert_eq!(told(&text, By::Proxy, "s.test"), "", "{text}");
            assert_eq!(told(&text, By::Https, "s.test"), "return 403", "{text}");
        }
    }

    #[test]
    fn variables_are_followed() {
        let flag = format!(
            "set $go 0; if ($scheme = http) {{ set $go 1; }} if ($go = 1) {{ {AWAY}; }} root /srv;"
        );
        assert!(told(&flag, By::Http, "s.test").contains(AWAY));
        assert!(!told(&flag, By::Https, "s.test").contains(AWAY));
        // A map, by text, by expression and by what is left.
        for map in [
            "default 0; http 1;",
            "default 1; https 0;",
            "~^http$ 1;",
            "default 0; ~*^HTTP$ yes;",
            "~http 0; http 1; ~https 0;",
        ] {
            let text = format!("map $scheme $go {{ {map} }} if ($go) {{ {AWAY}; }}");
            assert_eq!(told(&text, By::Http, "s.test"), AWAY, "{map}");
            assert_eq!(told(&text, By::Https, "s.test"), "", "{map}");
        }
        for unknown in ["include x; http 1;", "hostnames; http 1;"] {
            let text = format!("map $scheme $go {{ {unknown} }} if ($go) {{ return 403; }}");
            assert!(told(&text, By::Http, "s.test").starts_with("if"));
        }
        // Once somebody else may have set it, nobody knows.
        for other in [
            "if ($cookie_a) { set $ok 0; }",
            "set_by_lua_file $ok /x.lua;",
            "set_random $ok 0 1;",
        ] {
            let text = format!("set $ok 1; {other} if ($ok = 0) {{ return 403; }}");
            let left = told(&text, By::Https, "s.test");
            assert!(left.contains("if ($ok = 0) {return 403}"), "{left}");
        }
        // It has what the other had then, not what that is set to later.
        let text = "set $ok $sent; set $sent 1; if ($ok != 1) { return 403; }";
        let left = told(text, By::Https, "s.test");
        assert!(left.contains("return 403"), "{left}");
    }

    /// One that is made of itself comes to an end, and soon.
    #[test]
    fn what_goes_round_is_left_alone() {
        let round = "set $a x; ".to_owned() + &"set $a $a$a$a$a; ".repeat(12);
        for text in [
            round + "if ($a = y) { return 403; }",
            "map $a $b { default $a; } map $b $a { default $b; } if ($a) { return 403; }".into(),
            {
                let many = |from: &str| format!("${from}").repeat(200);
                let maps = ["b", "c", "d", "e", "f", "g"].windows(2);
                let maps =
                    maps.map(|w| format!("map $scheme ${} {{ default {}; }}\n", w[0], many(w[1])));
                maps.collect::<String>() + "if ($b = x) { return 403; }"
            },
        ] {
            let start = super::super::worked();
            assert!(told(&text, By::Https, "s.test").contains("return 403"));
            assert!(
                (super::super::worked() - start).as_secs() < 5,
                "{:?}",
                (super::super::worked() - start)
            );
        }
    }

    #[test]
    fn lines_count_in_the_order_they_are_run() {
        // The server's own come before those of a location.
        let text = format!(
            "location / {{ if ($go) {{ {AWAY}; }} root /srv; }} if ($scheme = http) {{ set $go 1; }}"
        );
        let sent = told(&text, By::Http, "s.test");
        assert!(sent.contains(&format!("{{{AWAY}; root /srv}}")), "{sent}");
        // What one location sets is not known in another in it.
        let text = "location /a { set $ok 1; location /a/b { if ($ok) { root /b; } root /c; } }";
        let inside = told(text, By::Http, "s.test");
        assert!(inside.contains("if ($ok) {root /b}; root /c"), "{inside}");
        // After `break` and `return` nothing is run.
        let text = format!("if ($scheme = https) {{ break; }} {AWAY}; root /srv;");
        assert_eq!(told(&text, By::Https, "s.test"), "root /srv");
        assert_eq!(
            told(&text, By::Http, "s.test"),
            format!("{AWAY}; root /srv")
        );
        let text = "if ($scheme = http) { return 301 https://a.test/; set $a 1; } return 404;";
        assert_eq!(told(text, By::Http, "s.test"), "return 301 https://a.test/");
        assert_eq!(told(text, By::Https, "s.test"), "return 404");
        // Other lines count wherever they stand.
        let text = "return 404; set_real_ip_from 10.0.0.0/8; if ($scheme = http) { gzip on; }";
        assert_eq!(
            told(text, By::Http, "s.test"),
            "return 404; set_real_ip_from 10.0.0.0/8"
        );
    }

    #[test]
    fn a_name_is_told_from_another() {
        // As certbot writes it.
        let text = "if ($host = www.s.test) { return 301 https://$host$request_uri; } return 404;";
        assert_eq!(told(text, By::Http, "www.s.test"), AWAY);
        assert_eq!(told(text, By::Http, "s.test"), "return 404");
        // Nothing is said for a wildcard's names: all are sent to HTTPS.
        assert_eq!(told(text, By::Http, ""), AWAY);
        assert_eq!(told(text, By::Https, ""), "return 404");

        let text =
            r"if ($host ~* ^www\.(.*)$) { set $bare $1; rewrite ^(.*)$ http://$bare$1 permanent; }";
        assert_eq!(
            told(text, By::Http, "www.s.test"),
            r"set $bare $1; rewrite ^(.*)$ http://s.test$1 permanent"
        );
        let text = r"if ($host ~ ^www\.(?<bare>.+)$) { return 301 https://$bare$request_uri; }";
        assert_eq!(
            told(text, By::Http, "www.s.test"),
            "return 301 https://s.test$request_uri"
        );
        assert_eq!(told(text, By::Http, "s.test"), "");
        // Another expression in between has its own `$1`.
        let text = r"if ($host ~ ^www\.(.*)$) { gzip on; } if ($uri ~ ^/(a)$) { set $x 1; } return 301 http://$1/;";
        let left = told(text, By::Http, "www.s.test");
        assert!(left.contains("return 301 http://$1/"), "{left}");
        let text = "if ($host !~* ^(s|www\\.s)\\.test$) { return 444; } root /srv;";
        assert_eq!(told(text, By::Http, "s.test"), "root /srv");
        assert_eq!(told(text, By::Http, "x.test"), "return 444; root /srv");
    }

    /// Where nobody can say whom a redirect to HTTPS is for, it is for all
    /// who come by plain HTTP; other conditions stay what they are.
    #[test]
    fn nobody_is_served_plainly_who_may_have_been_sent_to_https() {
        for (away, stays) in [
            ("return 301 https://$host$request_uri;", false),
            ("return https://$server_name$request_uri;", true),
            ("return 302 https://s.test$request_uri;", true),
            ("rewrite ^ https://$http_host$request_uri? permanent;", true),
        ] {
            let text = format!("if ($unknown) {{ {away} }} root /srv;");
            assert!(!told(&text, By::Http, "s.test").contains("if"), "{away}");
            let by_https = told(&text, By::Https, "s.test");
            assert_eq!(by_https.contains("if"), stays, "{away}");
        }
        for other in [
            "return 301 https://elsewhere.test$request_uri;",
            "return 301 https://s.test.elsewhere.test/;",
            "return 301 https://$hostname/;",
            "return 200 https://s.test/;",
            "return 403;",
        ] {
            let text = format!("if ($unknown) {{ {other} }} root /srv;");
            assert!(told(&text, By::Http, "s.test").contains("if"), "{other}");
        }
    }

    #[test]
    fn a_true_one_answers_before_its_scope_does() {
        let text =
            "location / { if ($scheme = http) { proxy_pass http://b; } proxy_pass http://a; }";
        assert_eq!(
            told(text, By::Http, "s.test"),
            "location / {proxy_pass http://a; proxy_pass http://b}"
        );
        assert_eq!(
            told(text, By::Https, "s.test"),
            "location / {proxy_pass http://a}"
        );
    }

    #[test]
    fn requests_that_are_treated_alike_are_read_once() {
        let names = ["a.test", "B.test", "c.test", "*.d.test"].map(str::to_owned);
        let kinds = |text: &str, https: bool| {
            let (maps, body) = maps_and_rest(text);
            let port = if https { "443" } else { "80" };
            let mut imp = Import::default();
            let all = told_apart(
                &body,
                &names,
                Came {
                    https,
                    port: Some(port),
                },
                &maps,
                &mut imp,
            );
            let of = |(k, _): &(Kind, Cow<'_, [Directive]>)| {
                let by = k.forwarded.as_ref().map(Said::to_string);
                (k.hosts.join(" "), by.unwrap_or_default())
            };
            all.iter().map(of).collect::<Vec<_>>()
        };
        let every = names.join(" ");
        let all = |by: &str| (every.clone(), by.to_owned());
        let some = |hosts: &str| (hosts.to_owned(), String::new());
        assert_eq!(kinds("root /srv;", false), [all("")]);
        let by_scheme = format!("if ($scheme = http) {{ {AWAY}; }}");
        assert_eq!(kinds(&by_scheme, false), [all("")]);
        let certbot = format!(
            "if ($host = a.test) {{ {AWAY}; }} if ($host = b.test) {{ {AWAY}; }} return 404;"
        );
        assert_eq!(
            kinds(&certbot, false),
            [some("a.test B.test *.d.test"), some("c.test")]
        );
        let forwarded = format!("if ($http_x_forwarded_proto != https) {{ {AWAY}; }}");
        assert_eq!(
            kinds(&forwarded, true),
            [all("x-forwarded-proto: http"), all("")]
        );
        assert_eq!(
            kinds(&forwarded, false),
            [all("x-forwarded-proto: https"), all("")]
        );
        // Whoever comes without one is served, as by the source.
        let two = format!(
            "if ($http_x_forwarded_proto = http) {{ {AWAY}; }} if ($http_cf_visitor ~ http\") {{ {AWAY}; }}"
        );
        assert_eq!(
            kinds(&two, false),
            [
                all("x-forwarded-proto: http"),
                all(r#"cf-visitor ~ http""#),
                all("")
            ]
        );
        // Through a map, and with nothing that depends on it.
        let mapped = format!(
            "map $http_x_forwarded_proto $plain {{ default 1; https 0; }} if ($plain) {{ {AWAY}; }}"
        );
        assert_eq!(kinds(&mapped, false).len(), 2);
        let idle = "if ($http_x_forwarded_proto = https) { set $fe on; } root /srv;";
        assert_eq!(kinds(idle, false), [all("")]);
    }

    /// After an `if` that nobody can settle a variable has one of a few
    /// values. What is the same with each of them is known.
    #[test]
    fn every_value_that_a_variable_may_have_counts() {
        let told_for = |sets: &str, asks: &str| {
            let text = format!(
                "set $go 0; if ($scheme = http) {{ set $go 1; }}
                 if ($request_uri = /health) {{ {sets} }}
                 if ($arg_b) {{ set $go \"${{go}}b\"; }}
                 if ({asks}) {{ return 403; }} root /srv;"
            );
            let told = told(&text, By::Https, "s.test");
            match told.split_once("{set $go ${go}b}; ").expect("the lines").1 {
                "root /srv" => "no",
                "return 403; root /srv" => "yes",
                _ => "open",
            }
        };
        for (sets, asks, wanted) in [
            ("set $go 0;", "$go = 1", "no"),
            ("set $go 0; set $go \"0\";", "$go = 1", "no"),
            ("set $x 1; set $go 0;", "$go = 1", "no"),
            ("set $go 2;", "$go = 1", "no"),
            ("set $go \"${go}a\";", "$go = 1", "no"),
            ("set $go \"${go}a\";", "$go ~ ^1", "no"),
            ("set $go \"${go}a\";", "$go !~ ^0", "no"),
            ("set $go \"${go}a\";", "$go != 1", "yes"),
            ("set $go \"${go}a\";", "$go ~ ^0a?b?$", "yes"),
            ("set $go \"${go}a\";", "$go = 0ab", "open"),
            ("set $go \"${go}a\";", "$go = 0", "open"),
            ("set $go \"${go}a\";", "$go", "open"),
            ("set $go 1;", "$go = 1", "open"),
            ("set $go 1; set $go 0;", "$go = 1", "open"),
            ("set $go 0; break; set $go 1;", "$go = 1", "open"),
            ("set $go $arg_go;", "$go = 1", "open"),
            ("set $go \"${go}$uri\";", "$go = 1", "open"),
        ] {
            assert_eq!(told_for(sets, asks), wanted, "{sets} {asks}");
        }
        // Too many to follow.
        let of = |n: usize| {
            let sets = (0..n).map(|i| format!("if ($arg_a = {i}) {{ set $go a{i}; }} "));
            let sets: String = sets.collect();
            let text = format!("set $go 0; {sets} if ($go = 1) {{ return 403; }}");
            told(&text, By::Http, "s.test").contains("return")
        };
        assert!(!of(3) && of(50));
        // One that is made of another has none of its own.
        let text = "set $a 0; if ($arg_a) { set $a 1; } set $b x$a; set $a 0;
                    if ($b = x1) { return 403; }";
        assert!(told(text, By::Http, "s.test").contains("if ($b = x1) {return 403}"));
    }

    /// However they are written, there is one kind of requests besides those
    /// without a header, and nothing to report.
    #[test]
    fn the_usual_redirects_to_https_stay_small() {
        let hosts = ["s.test".to_owned()];
        for lines in [
            "if ($http_x_forwarded_proto != https) { AWAY }",
            "if ($http_x_forwarded_proto !~ https) { AWAY }",
            "if ($http_x_forwarded_proto = http) { AWAY }",
            "if ($http_x_forwarded_proto ~* ^http$) { AWAY }",
            "if ($http_x_forwarded_proto ~ \"^http(,|$)\") { AWAY }",
            "if ($http_cf_visitor ~ '\"scheme\":\"http\"') { AWAY }",
            "if ($http_x_forwarded_port != 443) { AWAY }",
            "set $p $http_x_forwarded_proto; if ($p != https) { AWAY }",
            "set $go 0; if ($http_x_forwarded_proto = http) { set $go 1; } if ($go) { AWAY }",
            "map $http_x_forwarded_proto $go { default 0; http 1; } if ($go) { AWAY }",
            "map $http_x_forwarded_proto $go { default 1; https 0; } if ($go = 1) { AWAY }",
        ] {
            let (maps, body) = maps_and_rest(&lines.replace("AWAY", &format!("{AWAY};")));
            for (https, port) in [(false, "80"), (true, "443")] {
                let mut imp = Import::default();
                let all = told_apart(
                    &body,
                    &hosts,
                    Came {
                        https,
                        port: Some(port),
                    },
                    &maps,
                    &mut imp,
                );
                assert_eq!(all.len(), 2, "{lines} {https}: {all:?}");
                assert_eq!(imp.skipped, [], "{lines}");
            }
        }
    }

    /// Many names, each with its own condition: refused, not ground through.
    #[test]
    fn what_takes_too_long_is_refused() {
        let names: Vec<String> = (0..2000).map(|n| format!("n{n}.test")).collect();
        let text: String = (0..2000)
            .map(|n| format!("if ($host ~ ^n{n}\\.test$) {{ return 403; }}\n"))
            .collect();
        let body = parse(&text).expect("reads");
        let came = Came {
            https: false,
            port: Some("80"),
        };
        let mut imp = Import::default();
        let start = super::super::worked();
        told_apart(&body, &names, came, &Maps::default(), &mut imp);
        assert!(imp.exhausted());
        assert!(
            (super::super::worked() - start).as_secs() < 20,
            "{:?}",
            (super::super::worked() - start)
        );
    }
}
