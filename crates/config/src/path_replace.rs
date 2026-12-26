//! Regular expressions that change a path (`replace_regex`): what the
//! expression finds is replaced, with parts of it put back (`$1`).
//!
//! The first place that matches is replaced, as NGINX, Traefik and Caddy do
//! for an expression that begins with `^`; what is before and after it
//! stays. The expression sees the path as routes are matched by it, with
//! its escapes read; what is put back is taken from the path as it was
//! sent, so `%20` stays `%20`.
//!
//! Parts can only be had by following the expression through the path, state
//! by state: that takes the size of the expression times the length of the
//! path. Both are bounded, and so is their product ([`MAX_WORK`]). Whether it
//! is in the path at all is a table's to say, as for a route: only then is
//! it followed.

use crate::path_regex::{self, PathRegex, Size};
use regex_automata::nfa::thompson::{self, pikevm::PikeVM};
use regex_automata::util::captures::Captures;
use regex_automata::{Input, PatternID};
use std::ops::Range;
use std::sync::Arc;

/// Longest `with`, in bytes.
pub const MAX_WITH: usize = 1_024;
/// Longest path a replacement makes, in bytes.
pub const MAX_PATH: usize = 64 * 1024 - 2;
/// Most memory of one expression, in bytes.
const MAX_MEMORY: usize = 64 * 1024;
/// Most parts (`(…)`) of one expression.
const MAX_GROUPS: usize = 32;
/// Most states × parts × bytes of the path looked at at a time: some six
/// milliseconds. `^/api/v([0-9]+)/(.*)$` takes a path of 33,000 bytes.
const MAX_WORK: usize = 2_000_000;

/// A piece of `with`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Text(Box<str>),
    /// What a part of the expression matched; `0` is all of it.
    Group(usize),
}

/// What follows the expression, what to put in its place, and states × parts.
type Parts = (PikeVM, Box<[Piece]>, usize);

/// The path is too long for this expression, or would become so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLong;

/// A compiled replacement.
#[derive(Clone)]
pub struct Replacement {
    /// Whether the expression is in a path.
    test: Arc<PathRegex>,
    vm: PikeVM,
    with: Box<[Piece]>,
    /// States × parts.
    work: usize,
}

impl std::fmt::Debug for Replacement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replacement")
            .field("pattern", &self.pattern())
            .field("with", &self.with)
            .finish_non_exhaustive()
    }
}

impl Replacement {
    /// Compiles `regex` and reads `with`. The error names the field that is
    /// wrong, and why.
    pub fn new(regex: &str, with: &str) -> Result<Self, (&'static str, String)> {
        let (vm, with, work) = Self::parts(regex, with)?;
        Ok(Self {
            test: PathRegex::shared_path(regex).map_err(|e| ("regex", e))?,
            vm,
            with,
            work,
        })
    }

    /// The same without making one: what it costs, to be counted with the
    /// tables of other expressions.
    pub fn check(regex: &str, with: &str) -> Result<Size, (&'static str, String)> {
        let (vm, ..) = Self::parts(regex, with)?;
        let test = PathRegex::path_size(regex).map_err(|e| ("regex", e))?;
        let own = vm.get_nfa().memory_usage() + std::mem::size_of::<Self>();
        Ok(Size {
            memory: test.memory.saturating_add(own),
            steps: test.steps.saturating_add(path_regex::LEAST_STEPS),
        })
    }

    fn parts(regex: &str, with: &str) -> Result<Parts, (&'static str, String)> {
        let hir = path_regex::parse_path(regex).map_err(|e| ("regex", e))?;
        let too_large =
            || "is too large to replace with: use fewer or smaller repetitions such as {1,20}";
        let nfa = thompson::Compiler::new()
            .configure(
                thompson::Config::new()
                    .utf8(false)
                    .nfa_size_limit(Some(MAX_MEMORY))
                    .which_captures(thompson::WhichCaptures::All),
            )
            .build_from_hir(&hir)
            .map_err(|_| ("regex", too_large().to_owned()))?;
        let groups = nfa.group_info().group_len(PatternID::ZERO);
        if groups > MAX_GROUPS + 1 {
            return Err(("regex", format!("has more than {MAX_GROUPS} parts in (…)")));
        }
        let with = pieces(with, |name| match name.parse::<usize>() {
            Ok(n) if n < groups => Ok(n),
            Ok(n) => Err(match groups - 1 {
                0 => format!("names ${n}, but the expression has no part in (…)"),
                1 => format!("names ${n}, but the expression has one part in (…)"),
                has => format!("names ${n}, but the expression has {has} parts in (…)"),
            }),
            Err(_) => (nfa.group_info().to_index(PatternID::ZERO, name))
                .ok_or_else(|| format!("names ${{{name}}}, which the expression does not have")),
        })
        .map_err(|e| ("with", e))?;
        let work = nfa.states().len().saturating_mul(groups);
        let vm = PikeVM::new_from_nfa(nfa).map_err(|_| ("regex", too_large().to_owned()))?;
        Ok((vm, with.into(), work))
    }

    pub fn pattern(&self) -> &str {
        self.test.pattern()
    }

    /// Whether no path has more than one match, so that replacing the first
    /// is replacing all of them.
    pub fn matches_once(&self) -> bool {
        use regex_syntax::hir::Look;
        path_regex::parse_path(self.pattern()).is_ok_and(|hir| {
            let p = hir.properties();
            p.look_set_prefix().contains(Look::Start) || p.look_set_suffix().contains(Look::End)
        })
    }

    /// The path with the first match replaced; `None` when nothing matches.
    /// `text` is `raw` with its escapes read, and `at` says where each byte
    /// of it begins in `raw`, its end last.
    pub fn apply(&self, text: &str, at: &[usize], raw: &str) -> Result<Option<String>, TooLong> {
        if !self.test.is_match(text) {
            return Ok(None);
        }
        if self.work.saturating_mul(text.len() + 1) > MAX_WORK {
            return Err(TooLong);
        }
        let mut cache = self.vm.create_cache();
        let mut found: Captures = self.vm.create_captures();
        (self.vm).captures(&mut cache, Input::new(text.as_bytes()), &mut found);
        let Some(all) = found.get_match() else {
            return Ok(None);
        };
        // A part of a character (`.` is a byte) has no place of its own
        // where the path was sent with the character itself.
        let sent = |r: Range<usize>| raw.get(*at.get(r.start)?..*at.get(r.end)?);
        let (Some(before), Some(after)) = (sent(0..all.start()), sent(all.end()..text.len()))
        else {
            return Ok(None);
        };
        let mut out = String::with_capacity(raw.len() + 16);
        out.push_str(before);
        for piece in &self.with {
            match piece {
                Piece::Text(t) => out.push_str(t),
                // A part that took no part in the match is empty.
                Piece::Group(n) => {
                    if let Some(span) = found.get_group(*n) {
                        let Some(part) = sent(span.range()) else {
                            return Ok(None);
                        };
                        out.push_str(part);
                    }
                }
            }
            if out.len() > MAX_PATH {
                return Err(TooLong);
            }
        }
        out.push_str(after);
        (out.len() <= MAX_PATH).then_some(Some(out)).ok_or(TooLong)
    }
}

/// Reads `with`: `$1`, `${1}` and `${name}` are parts, `$$` is a `$`.
fn pieces(with: &str, group: impl Fn(&str) -> Result<usize, String>) -> Result<Vec<Piece>, String> {
    if with.len() > MAX_WITH {
        return Err(format!("longer than {MAX_WITH} bytes"));
    }
    // The last three are in no request target.
    let bad = |c: u8| !c.is_ascii_graphic() || b"?#%\\;<>`".contains(&c);
    if with.bytes().any(bad) {
        return Err("must be printable ASCII without ? # % ; \\ < > or `".into());
    }
    let mut out = Vec::new();
    let mut text = String::new();
    let mut rest = with;
    while let Some((before, after)) = rest.split_once('$') {
        text.push_str(before);
        if let Some(after) = after.strip_prefix('$') {
            text.push('$');
            rest = after;
            continue;
        }
        let (name, after) = match after.strip_prefix('{') {
            Some(named) => named
                .split_once('}')
                .ok_or("has '${' without its '}'".to_owned())?,
            None => after.split_at(after.bytes().take_while(u8::is_ascii_digit).count()),
        };
        if name.is_empty() {
            return Err(
                "has a '$' that names no part: write $1, ${name}, or $$ for a '$' itself".into(),
            );
        }
        if !text.is_empty() {
            out.push(Piece::Text(std::mem::take(&mut text).into()));
        }
        out.push(Piece::Group(group(name)?));
        rest = after;
    }
    text.push_str(rest);
    if text.split('/').any(|s| matches!(s, "." | "..")) && out.is_empty() {
        return Err("must not contain '.' or '..' segments".into());
    }
    if !text.is_empty() {
        out.push(Piece::Text(text.into()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(regex: &str, with: &str, path: &str) -> Option<String> {
        let at: Vec<usize> = (0..=path.len()).collect();
        Replacement::new(regex, with)
            .expect(regex)
            .apply(path, &at, path)
            .expect("short")
    }

    #[test]
    fn the_first_match_is_replaced_and_parts_put_back() {
        for (regex, with, path, out) in [
            ("^/api/(.*)$", "/$1", "/api/users/7", "/users/7"),
            ("^/api/(.*)$", "/$1", "/api/", "/"),
            ("^/v([0-9]+)/", "/api/${1}x/", "/v2/users", "/api/2x/users"),
            ("^/v([0-9]+)/", "/api/$1x/", "/v2/users", "/api/2x/users"),
            ("/old", "/new", "/a/old/old", "/a/new/old"),
            (r"\.html$", "", "/a/b.html", "/a/b"),
            ("(?P<id>[0-9]+)$", "by-id/${id}", "/u/42", "/u/by-id/42"),
            ("^/(a)|^/(b)", "/[$1$2]", "/b", "/[b]"),
            ("^/x", "/$$1$0", "/x", "/$1/x"),
            // The left-most, and of these the one written first.
            ("/(a|ab)", "/[$1]", "/abc", "/[a]bc"),
        ] {
            assert_eq!(apply(regex, with, path).as_deref(), Some(out), "{regex}");
        }
        assert_eq!(apply("^/api/", "/", "/apis"), None);
        let once = |x: &str| Replacement::new(x, "").expect(x).matches_once();
        assert!(once("^/api") && once(r"\.html$") && once("^/a|^/b"));
        assert!(!once("/api") && !once("^/a|/b"));
    }

    #[test]
    fn what_cannot_be_put_back_is_refused_when_written() {
        for (regex, with, field, why) in [
            ("^/(a", "/", "regex", "not a regular expression"),
            ("", "/", "regex", "must not be empty"),
            ("^/a%20", "/", "regex", "matches nothing"),
            ("^/a", "/$1", "with", "has no part in (…)"),
            ("^/(a)", "/$2", "with", "has one part in (…)"),
            ("^/(a)(b)", "/$12", "with", "has 2 parts in (…)"),
            ("^/(a)", "/${id}", "with", "does not have"),
            ("^/(a)", "/${1", "with", "without its '}'"),
            ("^/(a)", "/$", "with", "names no part"),
            ("^/(a)", "/$x", "with", "names no part"),
            ("^/(a)", "/${}", "with", "names no part"),
            ("^/(a)", "/x?q=$1", "with", "without ?"),
            ("^/(a)", "/`", "with", "or `"),
            ("^/(a)", "/<$1>", "with", "without ? # % ; \\ < >"),
            ("^/(a)", "/ü", "with", "printable ASCII"),
            ("^/(a)", "/../x", "with", "'..' segments"),
            (r"^/(\w{1,900}){1,900}", "/", "regex", "too large"),
        ] {
            let (at, e) = Replacement::new(regex, with).expect_err(with);
            assert!(at == field && e.contains(why), "{regex} {with}: {at}: {e}");
        }
        let many = "(a)".repeat(MAX_GROUPS + 1);
        assert!(Replacement::new(&many, "/").is_err());
        assert!(Replacement::new("^/a", &"x".repeat(MAX_WITH + 1)).is_err());
    }

    #[test]
    fn what_is_put_back_is_as_it_was_sent() {
        // `/a b/c` sent as `/a%20b/c`.
        let at = [0, 1, 2, 5, 6, 7, 8];
        let r = Replacement::new("^/([^/]+)/", "/x/$1/").expect("valid");
        assert_eq!(
            r.apply("/a b/c", &at, "/a%20b/c"),
            Ok(Some("/x/a%20b/c".into()))
        );
        // `ü` as itself: its first byte alone is no text.
        let at: Vec<usize> = (0..=3).collect();
        let r = Replacement::new("^/(.)", "/$1").expect("valid");
        assert_eq!(r.apply("/ü", &at, "/ü"), Ok(None));
    }

    #[test]
    fn long_paths_are_refused_rather_than_followed_for_long() {
        let at = |p: &str| (0..=p.len()).collect::<Vec<_>>();
        let long = format!("/api/{}", "a/".repeat(32_000));
        let r = Replacement::new("^/api/(.*)$", "/$1").expect("valid");
        assert!(r.apply(&long, &at(&long), &long).expect("ok").is_some());
        // One that would grow without end.
        let r = Replacement::new("^/api/(.*)$", &"$1".repeat(400)).expect("valid");
        assert_eq!(r.apply(&long, &at(&long), &long), Err(TooLong));
        let heavy = Replacement::new("/([a-z]{1,20}/){1,10}$", "/").expect("valid");
        assert_eq!(heavy.apply(&long, &at(&long), &long), Err(TooLong));
        assert!(heavy.apply("/a/b/", &at("/a/b/"), "/a/b/").is_ok());
        // It is not in this one, which is seen without following it.
        let other = format!("{long}!");
        assert_eq!(heavy.apply(&other, &at(&other), &other), Ok(None));
        // As much as is ever looked at at a time: nearly every state
        // is alive all along.
        let busy = Replacement::new("(([a-z/]{1,20}){1,10})$", "/").expect("valid");
        let most = format!("/{}", "a/".repeat(MAX_WORK / busy.work / 2 - 2));
        let began = std::time::Instant::now();
        assert!(busy.apply(&most, &at(&most), &most).expect("ok").is_some());
        let took = began.elapsed();
        assert!(took < std::time::Duration::from_secs(5), "{took:?}");
        eprintln!(
            "{} bytes, {} states x parts: {took:?}",
            most.len(),
            busy.work
        );
    }
}
