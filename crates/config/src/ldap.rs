//! `api_gateway.ldap_directories` and `middlewares.ldap`: sign-in against
//! an LDAP directory (ADR G0022), with the search filter (RFC 4515) parsed
//! here so that what a visitor types is only ever a value in it.

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::api_gateway::{ApiGatewaySettings, MAX_ROUTE_GROUPS};
use crate::{ConfigError, GatewayConfig, MiddlewareKind, Validator};

pub const MAX_LDAP_DIRECTORIES: usize = 16;
/// Servers of one directory, tried in order.
pub const MAX_LDAP_URLS: usize = 4;
const MAX_DN: usize = 1_024;
const MAX_FILTER: usize = 2_048;
const MAX_FILTER_DEPTH: usize = 16;
const MAX_FILTER_NODES: usize = 64;
/// Longest name a visitor may sign in with.
pub const MAX_USER: usize = 256;

/// One LDAP directory (Active Directory, OpenLDAP, FreeIPA, lldap).
///
/// With `user_dn`, the visitor's name and password are tried at once under
/// that name. Without it, the entry is looked up first (`base_dn`,
/// `user_filter`) as `bind_dn`, and the password is tried on what was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LdapDirectory {
    pub id: String,
    /// Only this tenant's routes may use it; absent: every route may.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Its servers (at most 4): `ldaps://host[:636]`, or
    /// `ldap://host[:389]`, which is encrypted with StartTLS before anything
    /// is sent. The next one is asked when one cannot be reached.
    pub urls: Vec<String>,
    /// `false`: talk to `ldap://` servers without encryption. Works only
    /// while their addresses are private: passwords cross that network
    /// readable.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub start_tls: bool,
    /// PEM roots that alone are trusted (a private CA); without it, the
    /// system's roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle: Option<PathBuf>,
    /// The account that looks users up; absent: the directory is asked
    /// without signing in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_dn: Option<String>,
    /// Its password: a regular file with mode 0600 or 0400.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_password_file: Option<PathBuf>,
    /// Try the visitor's password under this name, `{user}` being what they
    /// typed: `uid={user},ou=people,dc=example,dc=com`, or
    /// `{user}@corp.example.com` for Active Directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_dn: Option<String>,
    /// Where users are looked up, with everything below it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_dn: Option<String>,
    /// Which entry is the visitor's, `{user}` being what they typed. Must
    /// match one entry at most.
    #[serde(default = "default_user_filter")]
    pub user_filter: String,
    /// The attribute that names the user to the application and in quotas:
    /// `uid`, or `sAMAccountName` for Active Directory.
    #[serde(default = "default_user_attribute")]
    pub user_attribute: String,
    #[serde(default = "default_email_attribute")]
    pub email_attribute: String,
    /// The attribute of the user's entry that lists their groups.
    #[serde(default = "default_group_attribute")]
    pub group_attribute: String,
    /// For directories that keep no list of groups with the user: look the
    /// groups up below this name instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_base_dn: Option<String>,
    /// Which groups are the user's: `{dn}` is their entry, `{user}` their
    /// name.
    #[serde(default = "default_group_filter")]
    pub group_filter: String,
    /// How long a sign-in is remembered (0-3600): the time a changed
    /// password or a disabled account may still get in.
    #[serde(default = "default_cache")]
    pub cache_seconds: u32,
    /// Longest wait for the directory's answer (100-30000).
    #[serde(default = "default_timeout")]
    pub timeout_ms: u32,
}

fn yes() -> bool {
    true
}
#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
fn is_true(b: &bool) -> bool {
    *b
}
fn default_user_filter() -> String {
    "(uid={user})".into()
}
fn default_user_attribute() -> String {
    "uid".into()
}
fn default_email_attribute() -> String {
    "mail".into()
}
fn default_group_attribute() -> String {
    "memberOf".into()
}
fn default_group_filter() -> String {
    "(|(member={dn})(uniqueMember={dn})(memberUid={user}))".into()
}
fn default_cache() -> u32 {
    60
}
fn default_timeout() -> u32 {
    5_000
}

/// `middlewares.ldap`: the browser's own prompt asks for a name and a
/// password, and `directory` (an `ldap_directories` id) says whether they
/// are right.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LdapAuth {
    pub directory: String,
    /// Groups that may pass (at most 64): a user in none of them gets 403.
    /// Empty: everybody in the directory. A name (`ops`) or a whole entry
    /// (`cn=ops,ou=groups,dc=example,dc=com`), capital letters or not.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Send the user's name upstream in this header; any copy the client
    /// sent is removed first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_header: Option<String>,
    /// The same for the user's e-mail address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_header: Option<String>,
    /// The same for the names of the user's groups, separated by commas
    /// (`%`, commas and anything but printable ASCII in a name are
    /// percent-encoded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups_header: Option<String>,
}

/// A directory server's address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapUrl {
    /// `ldaps://`: encrypted from the first byte.
    pub tls: bool,
    /// A DNS name or an IP address (no brackets).
    pub host: String,
    pub port: u16,
}

impl LdapUrl {
    pub fn parse(url: &str) -> Result<Self, String> {
        let (tls, rest) = match (url.strip_prefix("ldaps://"), url.strip_prefix("ldap://")) {
            (Some(r), _) => (true, r),
            (_, Some(r)) => (false, r),
            _ => return Err("must start with ldaps:// or ldap://".into()),
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.contains(['/', '?', '@', '#']) {
            return Err("must be only a scheme, a host and a port".into());
        }
        crate::check_origin(&format!("https://{rest}"))?;
        let port_of = |p: &str| {
            p.parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("'{p}' is not a port"))
        };
        let (host, port) = match rest.strip_prefix('[') {
            Some(v6) => {
                let (h, after) = v6.split_once(']').ok_or("the bracket is not closed")?;
                let port = after.strip_prefix(':').map(port_of).transpose()?;
                (h, port)
            }
            None => match rest.split_once(':') {
                Some((h, p)) => (h, Some(port_of(p)?)),
                None => (rest, None),
            },
        };
        if host.is_empty() {
            return Err("needs a host".into());
        }
        Ok(Self {
            tls,
            host: host.to_owned(),
            port: port.unwrap_or(if tls { 636 } else { 389 }),
        })
    }
}

/// A piece of a template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Text(Vec<u8>),
    /// What the visitor typed as their name.
    User,
    /// The name of the visitor's entry.
    Dn,
}

/// A value in a filter: its parts, one after the other.
pub type Value = Vec<Part>;

/// A search filter (RFC 4515), its placeholders still in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filter {
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
    Present(String),
    Equal(String, Value),
    AtLeast(String, Value),
    AtMost(String, Value),
    Approx(String, Value),
    /// First piece, pieces between, last piece; absent ends are open.
    Substrings(String, Option<Value>, Vec<Value>, Option<Value>),
    Extensible {
        attribute: Option<String>,
        rule: Option<String>,
        value: Value,
        dn_attributes: bool,
    },
}

impl Filter {
    /// Parses `s`; `{user}` and, when `dn`, `{dn}` stand for values.
    pub fn parse(s: &str, dn: bool) -> Result<Self, String> {
        if s.len() > MAX_FILTER {
            return Err(format!("longer than {MAX_FILTER} bytes"));
        }
        let mut p = FilterParser {
            rest: s,
            dn,
            nodes: 0,
        };
        let f = p.filter(0)?;
        if p.rest.is_empty() {
            Ok(f)
        } else {
            Err(format!("'{}' after the end of the filter", clip(p.rest)))
        }
    }

    /// Whether a value of it is `what`.
    pub fn names(&self, what: &Part) -> bool {
        let has = |v: &Value| v.contains(what);
        match self {
            Self::And(l) | Self::Or(l) => l.iter().any(|f| f.names(what)),
            Self::Not(f) => f.names(what),
            Self::Present(_) => false,
            Self::Equal(_, v) | Self::AtLeast(_, v) | Self::AtMost(_, v) | Self::Approx(_, v) => {
                has(v)
            }
            Self::Substrings(_, a, m, z) => a.iter().chain(m).chain(z).any(has),
            Self::Extensible { value, .. } => has(value),
        }
    }
}

fn clip(s: &str) -> String {
    s.chars().take(20).collect()
}

struct FilterParser<'a> {
    rest: &'a str,
    dn: bool,
    nodes: usize,
}

impl FilterParser<'_> {
    fn eat(&mut self, c: char) -> bool {
        match self.rest.strip_prefix(c) {
            Some(r) => {
                self.rest = r;
                true
            }
            None => false,
        }
    }

    fn filter(&mut self, depth: usize) -> Result<Filter, String> {
        self.nodes += 1;
        if depth > MAX_FILTER_DEPTH || self.nodes > MAX_FILTER_NODES {
            return Err("nested too deeply or too long".into());
        }
        if !self.eat('(') {
            return Err(format!("expected '(' at '{}'", clip(self.rest)));
        }
        let f = if self.eat('&') {
            Filter::And(self.list(depth)?)
        } else if self.eat('|') {
            Filter::Or(self.list(depth)?)
        } else if self.eat('!') {
            Filter::Not(Box::new(self.filter(depth + 1)?))
        } else {
            // A `)` or `(` in a value is written `\29`, `\28`.
            let end = self
                .rest
                .find(['(', ')'])
                .ok_or("a parenthesis is not closed")?;
            let (item, rest) = self.rest.split_at(end);
            self.rest = rest;
            self.item(item)?
        };
        if self.eat(')') {
            Ok(f)
        } else {
            Err(format!("expected ')' at '{}'", clip(self.rest)))
        }
    }

    fn list(&mut self, depth: usize) -> Result<Vec<Filter>, String> {
        let mut out = Vec::new();
        while self.rest.starts_with('(') {
            out.push(self.filter(depth + 1)?);
        }
        if out.is_empty() {
            return Err("'&' and '|' need at least one filter".into());
        }
        Ok(out)
    }

    fn item(&self, s: &str) -> Result<Filter, String> {
        let (left, value) = s
            .split_once('=')
            .ok_or_else(|| format!("'{}' has no '='", clip(s)))?;
        if let Some(left) = left.strip_suffix(':') {
            return self.extensible(left, value);
        }
        let (kind, attribute) = match left.chars().next_back() {
            Some(c @ ('>' | '<' | '~')) => (Some(c), &left[..left.len() - 1]),
            _ => (None, left),
        };
        let a = attribute_name(attribute)?;
        Ok(match kind {
            Some('>') => Filter::AtLeast(a, self.value(value)?),
            Some('<') => Filter::AtMost(a, self.value(value)?),
            Some(_) => Filter::Approx(a, self.value(value)?),
            None if value == "*" => Filter::Present(a),
            None if value.contains('*') => {
                let pieces: Vec<&str> = value.split('*').collect();
                let (Some((first, middle)), true) = (pieces.split_first(), pieces.len() > 1) else {
                    return Err("not a filter".into());
                };
                let (last, middle) = middle.split_last().ok_or("not a filter")?;
                let end = |s: &str| (!s.is_empty()).then(|| self.value(s)).transpose();
                if middle.iter().any(|m| m.is_empty()) {
                    return Err("two '*' with nothing between them".into());
                }
                Filter::Substrings(
                    a,
                    end(first)?,
                    middle
                        .iter()
                        .map(|m| self.value(m))
                        .collect::<Result<_, _>>()?,
                    end(last)?,
                )
            }
            None => Filter::Equal(a, self.value(value)?),
        })
    }

    /// `attr:=v`, `attr:dn:=v`, `attr:rule:=v`, `:rule:=v`.
    fn extensible(&self, left: &str, value: &str) -> Result<Filter, String> {
        let mut parts = left.split(':');
        let attribute = match parts.next() {
            None | Some("") => None,
            Some(a) => Some(attribute_name(a)?),
        };
        let (mut dn_attributes, mut rule) = (false, None);
        for p in parts {
            if p.eq_ignore_ascii_case("dn") && !dn_attributes && rule.is_none() {
                dn_attributes = true;
            } else if rule.is_none() {
                rule = Some(attribute_name(p)?);
            } else {
                return Err(format!("'{}' is not a matching rule", clip(left)));
            }
        }
        if attribute.is_none() && rule.is_none() {
            return Err("a match needs an attribute or a rule".into());
        }
        Ok(Filter::Extensible {
            attribute,
            rule,
            value: self.value(value)?,
            dn_attributes,
        })
    }

    /// A value with its `\hh` escapes and placeholders read.
    fn value(&self, s: &str) -> Result<Value, String> {
        let mut out = Value::new();
        let mut text = Vec::new();
        let mut rest = s;
        while let Some(c) = rest.chars().next() {
            let holder = [("{user}", Part::User), ("{dn}", Part::Dn)]
                .into_iter()
                .find_map(|(n, p)| Some((rest.strip_prefix(n)?, p)));
            match (c, holder) {
                (_, Some((_, Part::Dn))) if !self.dn => {
                    return Err("{dn} is known only in group_filter".into());
                }
                (_, Some((after, part))) => {
                    if !text.is_empty() {
                        out.push(Part::Text(std::mem::take(&mut text)));
                    }
                    out.push(part);
                    rest = after;
                }
                ('{' | '}', None) => {
                    return Err("only {user} and {dn} may stand in braces; write \\7b and \\7d for the characters".into());
                }
                ('\\', None) => {
                    let b = rest
                        .get(1..3)
                        .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                        .and_then(|h| u8::from_str_radix(h, 16).ok())
                        .ok_or("'\\' must be followed by two hexadecimal digits")?;
                    text.push(b);
                    rest = &rest[3..];
                }
                ('*' | '\0', None) => {
                    return Err("'*' stands for text only after '='; write \\2a".into());
                }
                (c, None) => {
                    text.extend_from_slice(&rest.as_bytes()[..c.len_utf8()]);
                    rest = &rest[c.len_utf8()..];
                }
            }
        }
        if !text.is_empty() {
            out.push(Part::Text(text));
        }
        Ok(out)
    }
}

/// An attribute's name or number, options included (`cn`, `cn;lang-de`,
/// `1.2.840.113556.1.4.1941`).
fn attribute_name(s: &str) -> Result<String, String> {
    let ok = !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b';'));
    if ok {
        Ok(s.to_owned())
    } else {
        Err(format!("'{}' is not an attribute", clip(s)))
    }
}

/// The parts of `user_dn`.
pub fn user_dn_parts(template: &str) -> Result<Value, String> {
    let mut out = Value::new();
    let mut pieces = template.split("{user}");
    let text = |out: &mut Value, s: &str| {
        if s.contains(['{', '}']) {
            return Err("only {user} may stand in braces".to_owned());
        }
        if !s.is_empty() {
            out.push(Part::Text(s.as_bytes().to_vec()));
        }
        Ok(())
    };
    text(&mut out, pieces.next().unwrap_or_default())?;
    for p in pieces {
        out.push(Part::User);
        text(&mut out, p)?;
    }
    if out.contains(&Part::User) {
        Ok(out)
    } else {
        Err("needs {user}, the name the visitor types".into())
    }
}

/// Whether `user_dn` is a distinguished name (a typed name is escaped in
/// it) and not a login such as `{user}@corp.example.com`.
pub fn is_dn(template: &str) -> bool {
    template.contains('=')
}

/// Routes that ask for a password where anybody on the way can read it.
pub(crate) fn warnings(c: &GatewayConfig) -> impl Iterator<Item = ConfigError> + '_ {
    c.routes.iter().enumerate().filter_map(|(i, r)| {
        let l = c.listeners.iter().find(|l| {
            r.middlewares.runs(MiddlewareKind::Ldap)
                && r.listeners.contains(&l.name)
                && l.protocol == crate::ListenerProtocol::Http
        })?;
        Some(ConfigError {
            path: format!("routes[{i}].middlewares.ldap"),
            message: format!(
                "listener '{}' is not https: the passwords of the directory cross the network readable; serve this route over https",
                l.name
            ),
        })
    })
}

impl Validator {
    pub(crate) fn ldap_directories<'a>(
        &mut self,
        a: &'a ApiGatewaySettings,
        ids: &mut BTreeSet<&'a str>,
    ) {
        for (i, d) in a.ldap_directories.iter().enumerate() {
            let at = format!("api_gateway.ldap_directories[{i}]");
            self.id(&format!("{at}.id"), &d.id);
            if !ids.insert(d.id.as_str()) {
                self.err(
                    format!("{at}.id"),
                    format!("duplicate provider or client id '{}'", d.id),
                );
            }
            if let Some(t) = &d.tenant {
                self.id(&format!("{at}.tenant"), t);
            }
            if d.urls.is_empty() || d.urls.len() > MAX_LDAP_URLS {
                self.err(
                    format!("{at}.urls"),
                    format!("must list 1-{MAX_LDAP_URLS} servers"),
                );
            }
            let mut plain = false;
            for (j, u) in d.urls.iter().enumerate() {
                match LdapUrl::parse(u) {
                    Ok(u) => plain |= !u.tls,
                    Err(why) => self.err(format!("{at}.urls[{j}]"), why),
                }
            }
            if !d.start_tls && !plain {
                self.err(
                    format!("{at}.start_tls"),
                    "is only for ldap:// servers; ldaps:// is always encrypted",
                );
            }
            for (f, p) in [
                ("ca_bundle", &d.ca_bundle),
                ("bind_password_file", &d.bind_password_file),
            ] {
                if let Some(p) = p {
                    self.file_path(&format!("{at}.{f}"), p);
                }
            }
            for (f, v) in [
                ("bind_dn", &d.bind_dn),
                ("user_dn", &d.user_dn),
                ("base_dn", &d.base_dn),
                ("group_base_dn", &d.group_base_dn),
            ] {
                if let Some(v) = v {
                    self.text(&format!("{at}.{f}"), v, MAX_DN);
                }
            }
            if d.bind_dn.is_some() != d.bind_password_file.is_some() {
                self.err(
                    format!("{at}.bind_dn"),
                    "bind_dn and bind_password_file belong together",
                );
            }
            match &d.user_dn {
                Some(t) => {
                    if let Err(why) = user_dn_parts(t) {
                        self.err(format!("{at}.user_dn"), why);
                    }
                    if d.bind_dn.is_some() {
                        self.err(
                            format!("{at}.bind_dn"),
                            "is not used with user_dn: everybody signs in with their own name",
                        );
                    }
                    if !is_dn(t) && d.base_dn.is_none() {
                        self.err(
                            format!("{at}.base_dn"),
                            "is needed to find the user's entry, as user_dn is not the name of one",
                        );
                    }
                }
                None if d.base_dn.is_none() => self.err(
                    format!("{at}.base_dn"),
                    "is needed to look users up (or set user_dn)",
                ),
                None => {}
            }
            match Filter::parse(&d.user_filter, false) {
                Ok(f) if !f.names(&Part::User) => self.err(
                    format!("{at}.user_filter"),
                    "needs {user}, the name the visitor types",
                ),
                Ok(_) => {}
                Err(why) => self.err(format!("{at}.user_filter"), why),
            }
            match Filter::parse(&d.group_filter, true) {
                Ok(f) if !f.names(&Part::Dn) && !f.names(&Part::User) => self.err(
                    format!("{at}.group_filter"),
                    "needs {dn} or {user}, or everybody would be in every group",
                ),
                Ok(_) => {}
                Err(why) => self.err(format!("{at}.group_filter"), why),
            }
            for (f, v) in [
                ("user_attribute", &d.user_attribute),
                ("email_attribute", &d.email_attribute),
                ("group_attribute", &d.group_attribute),
            ] {
                if let Err(why) = attribute_name(v) {
                    self.err(format!("{at}.{f}"), why);
                }
            }
            if d.cache_seconds > 3_600 {
                self.err(format!("{at}.cache_seconds"), "must be 0-3600");
            }
            if !(100..=30_000).contains(&d.timeout_ms) {
                self.err(format!("{at}.timeout_ms"), "must be 100-30000");
            }
        }
    }

    pub(crate) fn ldap_middleware(&mut self, p: &str, l: &LdapAuth) {
        let q = format!("{p}.ldap");
        self.id(&format!("{q}.directory"), &l.directory);
        let mut names = BTreeSet::new();
        for (f, h) in [
            ("user_header", &l.user_header),
            ("email_header", &l.email_header),
            ("groups_header", &l.groups_header),
        ] {
            let Some(h) = h else { continue };
            self.consumer_header(&format!("{q}.{f}"), h, None);
            if !names.insert(h.to_ascii_lowercase()) {
                self.err(format!("{q}.{f}"), "is named twice");
            }
        }
        if l.groups.len() > MAX_ROUTE_GROUPS {
            self.err(
                format!("{q}.groups"),
                format!("more than {MAX_ROUTE_GROUPS} groups"),
            );
        }
        for (i, g) in l.groups.iter().enumerate() {
            self.text(&format!("{q}.groups[{i}]"), g, MAX_DN);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Value {
        vec![Part::Text(s.as_bytes().to_vec())]
    }

    #[test]
    fn filters_are_read_with_their_placeholders() {
        let f = Filter::parse(
            "(&(objectClass=person)(|(uid={user})(mail={user}@example.com))(!(locked=*)))",
            false,
        )
        .expect("parses");
        let at = vec![Part::User, Part::Text(b"@example.com".to_vec())];
        assert_eq!(
            f,
            Filter::And(vec![
                Filter::Equal("objectClass".into(), text("person")),
                Filter::Or(vec![
                    Filter::Equal("uid".into(), vec![Part::User]),
                    Filter::Equal("mail".into(), at),
                ]),
                Filter::Not(Box::new(Filter::Present("locked".into()))),
            ])
        );
        assert!(f.names(&Part::User) && !f.names(&Part::Dn));
        let nested = "(member:1.2.840.113556.1.4.1941:={dn})";
        assert_eq!(
            Filter::parse(nested, true).expect("parses"),
            Filter::Extensible {
                attribute: Some("member".into()),
                rule: Some("1.2.840.113556.1.4.1941".into()),
                value: vec![Part::Dn],
                dn_attributes: false,
            }
        );
        assert_eq!(
            Filter::parse("(cn=a*b\\2a*)", false).expect("parses"),
            Filter::Substrings("cn".into(), Some(text("a")), vec![text("b*")], None)
        );
        assert_eq!(
            Filter::parse("(n>=5)", false),
            Ok(Filter::AtLeast("n".into(), text("5")))
        );
    }

    #[test]
    fn what_is_no_filter_is_refused() {
        let deep = format!("{}(a=b){}", "(!".repeat(40), ")".repeat(40));
        let long = format!("(|{})", "(a=b)".repeat(100));
        for bad in [
            "",
            "uid={user}",
            "(uid={user}",
            "(uid={user}))",
            "(uid={user})(a=b)",
            "(&)",
            "(uid={name})",
            "(uid=\\zz)",
            "(uid=\\+1)",
            "(uid=\\4)",
            "(uid {user})",
            "(=x)",
            "(a b=x)",
            "(a=x**y)",
            "(a>=x*)",
            "(:=x)",
            "(member={dn})",
            "(a=é\\é)",
            &deep,
            &long,
        ] {
            assert!(Filter::parse(bad, false).is_err(), "{bad}");
        }
    }

    #[test]
    fn addresses_are_a_scheme_a_host_and_a_port() {
        let u = |s: &str| LdapUrl::parse(s).map(|u| (u.tls, u.host, u.port));
        assert_eq!(
            u("ldaps://dc1.corp.test"),
            Ok((true, "dc1.corp.test".into(), 636))
        );
        assert_eq!(
            u("ldap://10.0.0.5:3890/"),
            Ok((false, "10.0.0.5".into(), 3890))
        );
        assert_eq!(
            u("ldaps://[fd00::1]:1636"),
            Ok((true, "fd00::1".into(), 1636))
        );
        for bad in [
            "dc1.corp.test",
            "http://dc1.corp.test",
            "ldap://",
            "ldap://a:0",
            "ldap://a:99999",
            "ldap://u:p@a",
            "ldap://a/dc=corp",
            "ldap://a b",
        ] {
            assert!(LdapUrl::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_name_to_sign_in_with_needs_the_typed_one() {
        assert_eq!(
            user_dn_parts("uid={user},dc=x"),
            Ok(vec![
                Part::Text(b"uid=".to_vec()),
                Part::User,
                Part::Text(b",dc=x".to_vec())
            ])
        );
        assert!(user_dn_parts("uid=admin,dc=x").is_err());
        assert!(user_dn_parts("uid={user},dc={x}").is_err());
        assert!(is_dn("uid={user},dc=x") && !is_dn("{user}@corp.test"));
    }

    fn problems(dir: &serde_json::Value, ldap: &serde_json::Value) -> Vec<String> {
        let doc = serde_json::json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:1"}]}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                "middlewares": {"ldap": ldap},
                "action": {"type": "forward", "upstream": "u"}}],
            "api_gateway": {"ldap_directories": [dir]},
        });
        let c: GatewayConfig = serde_json::from_value(doc).expect("a document");
        match c.validate() {
            Ok(()) => Vec::new(),
            Err(e) => e.0.iter().map(ToString::to_string).collect(),
        }
    }

    #[test]
    fn a_directory_that_cannot_work_is_refused() {
        use serde_json::json;
        let good = json!({"id": "corp", "urls": ["ldaps://dc.test"], "base_dn": "dc=x",
            "bind_dn": "cn=a", "bind_password_file": "/s"});
        let mw = json!({"directory": "corp"});
        assert_eq!(problems(&good, &mw), Vec::<String>::new());
        for (field, value, at) in [
            ("urls", json!([]), "urls"),
            ("urls", json!(["https://dc.test"]), "urls[0]"),
            ("start_tls", json!(false), "start_tls"),
            ("bind_password_file", json!(null), "bind_dn"),
            ("bind_password_file", json!("s"), "bind_password_file"),
            ("base_dn", json!(null), "base_dn"),
            ("user_dn", json!("uid={user},dc=x"), "bind_dn"),
            ("user_dn", json!("uid=a,dc=x"), "user_dn"),
            ("user_filter", json!("(uid=a)"), "user_filter"),
            ("user_filter", json!("(uid={dn})"), "user_filter"),
            ("group_filter", json!("(cn=*)"), "group_filter"),
            ("user_attribute", json!("u id"), "user_attribute"),
            ("cache_seconds", json!(3601), "cache_seconds"),
            ("timeout_ms", json!(99), "timeout_ms"),
            (
                "tenant",
                json!("other"),
                "routes[0].middlewares.ldap.directory",
            ),
        ] {
            let mut d = good.clone();
            d[field] = value.clone();
            let found = problems(&d, &mw);
            assert!(
                found.iter().any(|p| p.contains(at)),
                "{field} {value}: {found:?}"
            );
        }
        let login = json!({"id": "corp", "urls": ["ldaps://dc.test"], "user_dn": "{user}@x.test"});
        assert!(problems(&login, &mw)[0].contains("base_dn"));
        for (bad, at) in [
            (json!({"directory": "none"}), "ldap.directory"),
            (
                json!({"directory": "corp", "user_header": "Host"}),
                "ldap.user_header",
            ),
            (
                json!({"directory": "corp", "user_header": "X-U", "groups_header": "x-u"}),
                "ldap.groups_header",
            ),
            (
                json!({"directory": "corp", "groups": [""]}),
                "ldap.groups[0]",
            ),
        ] {
            let found = problems(&good, &bad);
            assert!(found.iter().any(|p| p.contains(at)), "{bad}: {found:?}");
        }
    }

    #[test]
    fn a_route_with_directory_passwords_always_has_a_guard() {
        let mut m = crate::Middlewares {
            ldap: Some(Box::default()),
            ..Default::default()
        };
        assert_eq!(m.guard().map(|g| g.max_failures), Some(10));
        assert_eq!(m.access_order(), [crate::AccessStep::LoginGuard]);
        m.disabled = vec![MiddlewareKind::LoginGuard];
        assert!(m.runs(MiddlewareKind::LoginGuard));
        m.disabled = vec![MiddlewareKind::Ldap];
        assert!(m.guard().is_none() && m.access_order().is_empty());
    }
}
