//! Regular expressions for paths (a route's `path_regex`) and for the
//! values of request headers (a header condition's `regex`).
//!
//! An expression is searched for in the path, as NGINX, Traefik and Caddy
//! do: `^/api` matches what begins with `/api`, `\.php$` what ends with
//! `.php`. It is turned into a table when the document is loaded, and a
//! request walks through that table once, a step for each byte: no
//! expression makes a path slow to match. What would need too large a
//! table is refused when it is written.
//!
//! Bytes, not characters: `\d`, `\w` and `(?i)` are about ASCII, as paths
//! are.

use regex_automata::dfa::{Automaton, StartKind, dense};
use regex_automata::nfa::thompson;
use regex_automata::{Anchored, Input, MatchKind};
use regex_syntax::hir::{Class, Hir, HirKind, Look};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

/// Longest expression, in bytes.
pub const MAX_LEN: usize = 1_024;
/// Largest table of one expression, in bytes.
const MAX_TABLE: usize = 256 * 1024;
/// Largest set of tables in a document, in bytes.
pub const MAX_TABLES: usize = 32 * 1024 * 1024;
/// Most memory used to build a table, in bytes.
const MAX_BUILD: usize = 256 * 1024;
/// Most steps of building the tables of one document, each expression
/// counted once: a few seconds.
pub const MAX_STEPS: usize = 4_000_000_000;
/// What reading an expression counts, however small its table.
pub(crate) const LEAST_STEPS: usize = 500_000;
/// Longest header value an expression is looked for in, in bytes: many
/// routes may each look at the same one.
pub const MAX_VALUE: usize = 8 * 1024;

/// `text` as an expression that matches it and nothing else.
pub fn quoted(text: &str) -> String {
    regex_syntax::escape(text)
}

/// How many expressions are remembered with the size of their table.
const REMEMBERED: usize = 16_384;

/// What an expression costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Size {
    /// Bytes its table takes.
    pub memory: usize,
    /// At most so many steps, of about a nanosecond, to build it: for each
    /// state of the table, all places in the expression may be looked at
    /// for each kind of byte. A small table can take long:
    /// `((a*){60}){60}` repeats 3,600 times what comes to one state.
    pub steps: usize,
}

/// By expression: what it costs, or why there is none.
type Sizes = HashMap<Box<str>, Result<Size, String>>;

/// Expressions compiled before. Building one takes a thousand times as long as reading the
/// document around it, and the same documents are checked again and again.
static SIZES: Mutex<Option<Sizes>> = Mutex::new(None);

/// The expressions in use, by what was written.
static IN_USE: Mutex<Option<HashMap<Box<str>, Weak<PathRegex>>>> = Mutex::new(None);

/// A compiled expression.
#[derive(Clone)]
pub struct PathRegex {
    pattern: Box<str>,
    fixed: Box<str>,
    begins: usize,
    table: dense::DFA<Vec<u32>>,
    steps: usize,
}

impl std::fmt::Debug for PathRegex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PathRegex").field(&self.pattern).finish()
    }
}

impl PathRegex {
    /// Compiles `pattern` for paths; the error says what is wrong with it.
    pub fn new(pattern: &str) -> Result<Self, String> {
        of_paths(pattern)?;
        Self::for_value(pattern)
    }

    /// What `pattern` costs as an expression for paths, or why it cannot be
    /// one. Remembered, unlike [`Self::new`].
    pub fn path_size(pattern: &str) -> Result<Size, String> {
        of_paths(pattern)?;
        Self::value_size(pattern)
    }

    /// The same for header values.
    pub fn value_size(pattern: &str) -> Result<Size, String> {
        let sizes = || SIZES.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(known) = sizes().as_ref().and_then(|m| m.get(pattern)) {
            return known.clone();
        }
        // Not under the lock: others need not wait for this one.
        let size = Self::for_value(pattern).map(|x| x.size());
        if pattern.len() <= MAX_LEN {
            let mut sizes = sizes();
            let known = sizes.get_or_insert_default();
            if known.len() >= REMEMBERED {
                known.clear();
            }
            known.insert(pattern.into(), size.clone());
        }
        size
    }

    /// [`Self::new`], once for as long as somebody has it: a thousand
    /// routes may have the same expression, and a new document has most of
    /// those of the one before.
    pub fn shared_path(pattern: &str) -> Result<Arc<Self>, String> {
        of_paths(pattern)?;
        Self::shared_value(pattern)
    }

    /// The same for header values.
    pub fn shared_value(pattern: &str) -> Result<Arc<Self>, String> {
        let in_use = || IN_USE.lock().unwrap_or_else(PoisonError::into_inner);
        let known = |m: &HashMap<Box<str>, Weak<Self>>| m.get(pattern)?.upgrade();
        if let Some(x) = in_use().as_ref().and_then(known) {
            return Ok(x);
        }
        // Not under the lock: others need not wait for this one.
        let x = Arc::new(Self::for_value(pattern)?);
        let mut in_use = in_use();
        let all = in_use.get_or_insert_default();
        if all.len() == all.capacity() {
            all.retain(|_, x| x.strong_count() > 0);
        }
        all.insert(pattern.into(), Arc::downgrade(&x));
        Ok(x)
    }

    /// Whether `pattern` can be read as an expression for paths; whether
    /// its table is too large is not looked at, which takes far longer.
    pub fn check_path(pattern: &str) -> Result<(), String> {
        of_paths(pattern)?;
        Self::check_value(pattern)
    }

    /// The same for header values.
    pub fn check_value(pattern: &str) -> Result<(), String> {
        parse(pattern).map(drop)
    }

    /// Compiles `pattern` for header values, which are compared as sent.
    pub fn for_value(pattern: &str) -> Result<Self, String> {
        let hir = parse(pattern)?;
        let mut fixed = Vec::new();
        beginning(&hir, &mut fixed);
        let begins = beginning_len(&hir);
        let too_large =
            || "needs too much memory: use fewer or smaller repetitions such as {1,100}".to_owned();
        let nfa = thompson::Compiler::new()
            .configure(
                thompson::Config::new()
                    .utf8(false)
                    .nfa_size_limit(Some(MAX_BUILD))
                    .which_captures(thompson::WhichCaptures::None),
            )
            .build_from_hir(&hir)
            .map_err(|_| too_large())?;
        let table = dense::Builder::new()
            .configure(
                dense::Config::new()
                    // Whether it matches is all that is asked.
                    .match_kind(MatchKind::All)
                    .start_kind(StartKind::Unanchored)
                    .dfa_size_limit(Some(MAX_TABLE))
                    .determinize_size_limit(Some(MAX_BUILD)),
            )
            .build_from_nfa(&nfa)
            .map_err(|_| too_large())?;
        let steps = nfa.states().len().saturating_mul(table.memory_usage());
        Ok(Self {
            pattern: pattern.into(),
            fixed: String::from_utf8(fixed).unwrap_or_default().into(),
            begins,
            steps: steps.max(LEAST_STEPS),
            table,
        })
    }

    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// What every matching path begins with, as far as the expression says
    /// so plainly: `/api/v` for `^/api/v[0-9]+`, nothing for `\.php$`.
    pub fn fixed(&self) -> &str {
        &self.fixed
    }

    /// How closely it describes a path: the length of the text every match
    /// begins with. Unlike in [`Self::fixed`] the letters of that text may
    /// be of either case: 4 for `(?i)^/api`.
    pub fn closeness(&self) -> usize {
        self.begins
    }

    pub fn is_match(&self, path: &str) -> bool {
        self.found_in(path.as_bytes())
    }

    /// Whether it is found in a header's value; never in one longer than
    /// [`MAX_VALUE`].
    pub fn is_value(&self, value: &[u8]) -> bool {
        value.len() <= MAX_VALUE && self.found_in(value)
    }

    fn found_in(&self, bytes: &[u8]) -> bool {
        let input = Input::new(bytes).anchored(Anchored::No).earliest(true);
        // An error means a byte the table cannot take: there are none, as
        // it was built for all of them.
        matches!(self.table.try_search_fwd(&input), Ok(Some(_)))
    }

    /// Whether some path that ends with `last` matches.
    pub fn matches_ending(&self, last: u8) -> bool {
        let input = Input::new("").anchored(Anchored::No);
        let Ok(start) = self.table.start_state_forward(&input) else {
            return true;
        };
        let t = &self.table;
        let (mut seen, mut left) = (std::collections::HashSet::from([start]), vec![start]);
        while let Some(at) = left.pop() {
            // A match is known one byte after it.
            let ends = t.next_state(at, last);
            if [at, ends, t.next_eoi_state(ends)]
                .iter()
                .any(|s| t.is_match_state(*s))
            {
                return true;
            }
            for b in 0..=u8::MAX {
                let next = t.next_state(at, b);
                if !t.is_dead_state(next) && !t.is_quit_state(next) && seen.insert(next) {
                    left.push(next);
                }
            }
        }
        false
    }

    /// Bytes its table takes.
    pub fn memory(&self) -> usize {
        self.table.memory_usage()
    }

    pub fn size(&self) -> Size {
        Size {
            memory: self.memory(),
            steps: self.steps,
        }
    }
}

/// What is asked of an expression for paths beyond what every one needs.
fn of_paths(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("must not be empty (leave it out to match every path)".into());
    }
    match never_seen(pattern) {
        Some((written, read)) => Err(format!(
            "'{written}' matches nothing, since paths are compared with their escapes read: write '{read}'"
        )),
        None => Ok(()),
    }
}

/// Reads an expression for paths.
pub(crate) fn parse_path(pattern: &str) -> Result<Hir, String> {
    if !pattern.is_empty() {
        of_paths(pattern)?;
    }
    parse(pattern)
}

fn parse(pattern: &str) -> Result<Hir, String> {
    if pattern.is_empty() {
        return Err("must not be empty".into());
    }
    if pattern.len() > MAX_LEN {
        return Err(format!("longer than {MAX_LEN} bytes"));
    }
    if pattern.chars().any(char::is_control) {
        return Err("must not contain control characters".into());
    }
    regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .nest_limit(64)
        .build()
        .parse(pattern)
        .map_err(|e| format!("not a regular expression: {}", reason(&e)))
}

/// The first run of escapes (`%2F`) in `pattern` that no path has when it
/// is compared, and what stands there instead: the text they are for.
/// Control characters and what is not UTF-8 stay escaped, in upper case.
fn never_seen(pattern: &str) -> Option<(&str, String)> {
    let b = pattern.as_bytes();
    let escape = |i: usize| -> Option<u8> {
        let hex = |at: usize| char::from(*b.get(at)?).to_digit(16);
        if b.get(i) != Some(&b'%') {
            return None;
        }
        u8::try_from(hex(i + 1)? * 16 + hex(i + 2)?).ok()
    };
    let mut i = 0;
    while i < b.len() {
        let start = i;
        let mut bytes = Vec::new();
        while let Some(c) = escape(i) {
            bytes.push(c);
            i += 3;
        }
        if bytes.is_empty() {
            i += 1;
            continue;
        }
        let mut read = String::new();
        for chunk in bytes.utf8_chunks() {
            for c in chunk.valid().chars() {
                if c.is_ascii_control() {
                    read.push_str(&format!("%{:02X}", u32::from(c)));
                } else {
                    read.push_str(&regex_syntax::escape(c.encode_utf8(&mut [0; 4])));
                }
            }
            for byte in chunk.invalid() {
                read.push_str(&format!("%{byte:02X}"));
            }
        }
        if read != pattern[start..i] {
            return Some((&pattern[start..i], read));
        }
    }
    None
}

/// The message of a parse error without the drawing around it.
fn reason(e: &regex_syntax::Error) -> String {
    match e {
        regex_syntax::Error::Parse(e) => {
            format!("{} at character {}", e.kind(), e.span().start.column)
        }
        regex_syntax::Error::Translate(e) => {
            format!("{} at character {}", e.kind(), e.span().start.column)
        }
        _ => "it cannot be read".to_owned(),
    }
}

/// How many parts in `(…)` an expression for paths has.
pub fn parts(pattern: &str) -> Result<usize, String> {
    Ok(parse_path(pattern)?.properties().explicit_captures_len())
}

/// What stands after a `^` at the beginning.
fn after_start(hir: &Hir) -> &[Hir] {
    match hir.kind() {
        HirKind::Concat(parts) => match parts.split_first() {
            Some((first, rest)) if matches!(first.kind(), HirKind::Look(Look::Start)) => rest,
            _ => &[],
        },
        _ => &[],
    }
}

/// Appends the literal text right after a `^` at the beginning.
fn beginning(hir: &Hir, out: &mut Vec<u8>) {
    for part in after_start(hir) {
        if !literal(part, out) {
            break;
        }
    }
}

/// The length of that text, letters of either case included.
fn beginning_len(hir: &Hir) -> usize {
    /// Counts what `hir` begins with; `true` when that is all of it.
    fn count(hir: &Hir, n: &mut usize) -> bool {
        match hir.kind() {
            HirKind::Class(c) => {
                let mut any = Vec::new();
                match c {
                    Class::Bytes(c) => {
                        any.extend(
                            c.ranges()
                                .iter()
                                .map(|r| (r.start().into(), r.end().into())),
                        );
                    }
                    Class::Unicode(c) => {
                        any.extend(c.ranges().iter().map(|r| (r.start(), r.end())));
                    }
                }
                let letter = matches!(any[..], [(a, b), (c, d)]
                    if a == b && c == d && a.is_ascii_uppercase() && a.to_ascii_lowercase() == c);
                *n += usize::from(letter);
                letter
            }
            HirKind::Capture(c) => count(&c.sub, n),
            HirKind::Concat(parts) => parts.iter().all(|p| count(p, n)),
            HirKind::Repetition(r) if r.min > 0 => {
                count(&r.sub, n);
                false
            }
            _ => {
                let mut text = Vec::new();
                let all = literal(hir, &mut text);
                *n += text.len();
                all
            }
        }
    }
    let mut n = 0;
    for part in after_start(hir) {
        if !count(part, &mut n) {
            break;
        }
    }
    n
}

/// Appends what `hir` begins with; `true` when that is all of it.
fn literal(hir: &Hir, out: &mut Vec<u8>) -> bool {
    match hir.kind() {
        HirKind::Empty => true,
        HirKind::Literal(l) => {
            let ascii = l.0.iter().take_while(|b| b.is_ascii()).count();
            out.extend_from_slice(&l.0[..ascii]);
            ascii == l.0.len()
        }
        HirKind::Capture(c) => literal(&c.sub, out),
        HirKind::Concat(parts) => parts.iter().all(|p| literal(p, out)),
        HirKind::Repetition(r) if r.min > 0 => {
            literal(&r.sub, out);
            false
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, path: &str) -> bool {
        PathRegex::new(pattern).expect(pattern).is_match(path)
    }

    #[test]
    fn expressions_are_searched_for_in_the_path() {
        assert!(matches("^/api", "/api"));
        assert!(matches("^/api", "/apix/y"));
        assert!(!matches("^/api", "/x/api"));
        assert!(matches("/api", "/x/api"));
        assert!(matches(r"\.php$", "/a/b.php"));
        assert!(!matches(r"\.php$", "/a/b.php/c"));
        assert!(matches(r"(?i)\.(png|jpe?g)$", "/A.JPG"));
        assert!(!matches(r"\.(png|jpe?g)$", "/A.JPG"));
        assert!(matches(r"^/users/\d+/orders$", "/users/42/orders"));
        assert!(!matches(r"^/users/\d+/orders$", "/users/4x/orders"));
        assert!(!matches(r"^/users/\d+/orders$", "/users/٤٢/orders"));
        assert!(matches(r"^/[^/]+/edit\b", "/ü/edit/x"));
        assert!(!matches(r"^/[^/]+/edit\b", "/ü/editor"));
        assert!(matches("^/$|^/home$", "/"));
        assert!(matches("a|", "/b"));
    }

    #[test]
    fn escapes_no_path_has_are_refused() {
        for (pattern, written, read) in [
            ("^/a%20b", "%20", " "),
            ("^/%C3%BC", "%C3%BC", "ü"),
            ("%2e%2E", "%2e%2E", r"\.\."),
            ("^/x%0a$", "%0a", "%0A"),
            ("%ff", "%ff", "%FF"),
            ("a%0A%41", "%0A%41", "%0AA"),
        ] {
            let e = PathRegex::new(pattern).expect_err(pattern);
            assert!(
                e.starts_with(&format!("'{written}' ")) && e.ends_with(&format!("'{read}'")),
                "{e}"
            );
        }
        for fine in ["^/x%0A$", "%FF", "100%", "%[0-9A-F]{2}", "%zz"] {
            assert!(PathRegex::new(fine).is_ok(), "{fine}");
        }
    }

    #[test]
    fn values_of_headers_are_compared_as_sent() {
        let x = |p: &str| PathRegex::for_value(p).expect(p);
        assert!(x("(?i)curl|wget").is_value(b"Wget/1.21"));
        assert!(!x("(?i)curl|wget").is_value(b"Mozilla/5.0"));
        // Nothing is read in them, so an escape stands for itself.
        assert!(x("a%20b").is_value(b"a%20b"));
        assert!(PathRegex::new("a%20b").is_err());
        assert!(x("^.+$").is_value(b"\xff\xfe"));
        assert!(!x("^.+$").is_value(b""));
        assert!(x("^a*$").is_value(&[b'a'; MAX_VALUE]));
        assert!(!x("^a*$").is_value(&[b'a'; MAX_VALUE + 1]));
        assert!(PathRegex::for_value("").is_err());
        assert!(PathRegex::for_value("(").is_err());
    }

    #[test]
    fn the_plain_beginning_is_found() {
        let fixed = |p: &str| PathRegex::new(p).expect(p).fixed().to_owned();
        assert_eq!(fixed("^/api/v[0-9]+/x"), "/api/v");
        assert_eq!(fixed("^/private"), "/private");
        assert_eq!(fixed("^/api/?$"), "/api");
        assert_eq!(fixed("^(/a(/b))/c"), "/a/b/c");
        assert_eq!(fixed("^/a(?:b)+c"), "/ab");
        assert_eq!(fixed("^/a(?:b)*c"), "/a");
        assert_eq!(fixed("^/(?:a|b)/c"), "/");
        for none in [
            "/api", r"\.php$", "^/a|^/b", "(?i)^api", "(?m)^/a", "^", "^[a]?/x",
        ] {
            assert_eq!(fixed(none), "", "{none}");
        }
    }

    #[test]
    fn letters_of_either_case_are_as_close_as_plain_ones() {
        for (pattern, len) in [
            ("^/api/v[0-9]+/x", 6),
            ("(?i)^/api/v[0-9]+/x", 6),
            ("(?i)^/api", 4),
            ("(?i)^(?:/api(/|$)(.*))", 4),
            ("(?i)^/a(b/)c", 5),
            ("^/a[bB]c", 4),
            ("^/a[bc]d", 2),
            ("^/a[b-c]d", 2),
            ("^/a[bB]?c", 2),
            ("(?i)^/api/?$", 4),
            ("(?i)/api", 0),
            ("(?i)^/a|^/b", 1),
            ("^", 0),
        ] {
            assert_eq!(
                PathRegex::new(pattern).expect(pattern).closeness(),
                len,
                "{pattern}"
            );
        }
        assert_eq!(parts("^/a(/|$)(?:x)(.*)"), Ok(2));
        assert!(parts("(").is_err());
    }

    #[test]
    fn what_cannot_be_compiled_is_refused_with_a_reason() {
        let why = |p: &str| PathRegex::new(p).expect_err(p);
        assert!(why("").contains("empty"));
        assert!(why(&"a".repeat(MAX_LEN + 1)).contains("longer"));
        assert!(why("^/a(b").contains("not a regular expression"));
        assert!(why("^/a(b").contains("character 4"), "{}", why("^/a(b"));
        // References and looking around are not regular.
        assert!(why(r"(a)\1").contains("not a regular expression"));
        assert!(why("(?=a)").contains("not a regular expression"));
        assert!(why("a\nb").contains("control"));
        for huge in [
            "((a{100}){100}){100}",
            "[ab]*a[ab]{40}",
            "(?:x{1000}){1000}",
            &"(".repeat(200),
        ] {
            let start = std::time::Instant::now();
            assert!(PathRegex::new(huge).is_err(), "{huge}");
            assert!(start.elapsed().as_secs() < 2, "{huge}");
        }
    }

    #[test]
    fn sizes_are_those_of_the_tables_and_remembered() {
        for x in ["^/api", r"(?i)\.(png|jpe?g)$", "[ab]*a[ab]{9}"] {
            let size = PathRegex::new(x).expect(x).size();
            for _ in 0..2 {
                assert_eq!(PathRegex::path_size(x), Ok(size), "{x}");
                assert_eq!(PathRegex::value_size(x), Ok(size), "{x}");
            }
        }
        // What only paths refuse is refused for them alone.
        assert!(PathRegex::value_size("a%20b").is_ok());
        assert!(PathRegex::path_size("a%20b").is_err());
        for bad in ["", "(", "[ab]*a[ab]{40}", &"a".repeat(MAX_LEN + 1)] {
            let why = PathRegex::for_value(bad).expect_err(bad);
            for _ in 0..2 {
                assert_eq!(PathRegex::value_size(bad), Err(why.clone()), "{bad}");
            }
        }
        assert!(PathRegex::check_value("(").is_err());
        assert!(PathRegex::check_path("a%20b").is_err());
        let start = std::time::Instant::now();
        for _ in 0..10_000 {
            assert!(PathRegex::value_size("[ab]*a[ab]{40}").is_err());
        }
        assert!(start.elapsed().as_secs() < 2);
        for i in 0..REMEMBERED + 10 {
            assert!(PathRegex::value_size(&format!("^{i}$")).is_ok());
        }
        let known = SIZES.lock().expect("lock").as_ref().map_or(0, HashMap::len);
        assert!(known <= REMEMBERED, "{known}");
    }

    #[test]
    fn an_expression_in_use_is_built_once() {
        let x = PathRegex::shared_value("^in-use-[0-9]+$").expect("regex");
        let again = PathRegex::shared_path("^in-use-[0-9]+$").expect("regex");
        assert!(Arc::ptr_eq(&x, &again));
        assert!(again.is_match("in-use-7"));
        assert!(PathRegex::shared_path("a%20b").is_err());
        assert!(PathRegex::shared_value("(").is_err());
        let (left, before) = (Arc::downgrade(&x), Arc::as_ptr(&x));
        drop((x, again));
        assert!(left.upgrade().is_none(), "nobody has it, so it is gone");
        let new = PathRegex::shared_value("^in-use-[0-9]+$").expect("regex");
        assert!(new.is_value(b"in-use-1") || before == Arc::as_ptr(&new));
        // What nobody has makes room.
        for i in 0..5_000 {
            PathRegex::shared_value(&format!("^gone-{i}$")).expect("regex");
        }
        let all = IN_USE.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(all.as_ref().is_some_and(|m| m.len() < 1_000));
    }

    #[test]
    fn a_small_table_that_takes_long_to_build_says_so() {
        let size = |x: &str| PathRegex::for_value(x).expect(x).size();
        let (plain, slow) = (size("^/api/v[0-9]+$"), size(".*((a*){30}){30}x"));
        assert_eq!(plain.steps, LEAST_STEPS);
        assert!(slow.memory < 4 * 1024, "{slow:?}");
        assert!(slow.steps > LEAST_STEPS, "{slow:?}");
        let why = PathRegex::for_value("((a*){90}){90}").expect_err("too large");
        assert!(why.contains("too much memory"), "{why}");
        // Long ones that are no trouble.
        for x in [
            r"^[\w.+-]{1,64}@[\w-]{1,63}(\.[\w-]{1,63}){1,4}$",
            r"^Bearer [A-Za-z0-9_-]{1,1000}$",
            r"^/(?:[a-z]{2}(?:-[a-z]{2})?/)?products/[0-9]{1,12}(?:/[\w-]{1,200})?$",
            "(?i)(googlebot|bingbot|ahrefsbot|semrushbot|mj12bot|dotbot|petalbot|yandexbot|gptbot|ccbot|bytespider)",
        ] {
            size(x);
        }
    }

    #[test]
    fn a_long_path_is_matched_in_one_pass() {
        // Exponential for engines that go back.
        let r = PathRegex::new("^(/a+)+$").expect("regex");
        let path = format!("/{}!", "a".repeat(60_000));
        let start = std::time::Instant::now();
        assert!(!r.is_match(&path));
        assert!(start.elapsed().as_millis() < 500);
        assert!(r.memory() < 16 * 1024, "{}", r.memory());
    }

    #[test]
    fn what_a_match_can_end_with_is_known() {
        // Against every path of up to five of these bytes.
        let bytes = *b"/a.c";
        let mut paths = vec![String::new()];
        for _ in 0..5 {
            for i in 0..paths.len() {
                for b in bytes {
                    let mut p = paths[i].clone();
                    p.push(char::from(b));
                    paths.push(p);
                }
            }
            paths.sort_unstable();
            paths.dedup();
        }
        for x in [
            r"\.c$",
            r"(?i)\.(c|a)$",
            "^/a",
            "^/a$",
            "^/a/$",
            "/$",
            "a",
            "^/a[^/]*$",
            "^/(?:a/)?c$",
            "^/[ac]+/?$",
            "^$",
            "c/$|a$",
            "^/a(?:/|$)",
        ] {
            let r = PathRegex::new(x).expect(x);
            for b in bytes {
                let found = paths
                    .iter()
                    .any(|p| p.as_bytes().last() == Some(&b) && r.is_match(p));
                assert_eq!(r.matches_ending(b), found, "{x} {}", char::from(b));
            }
        }
    }
}
