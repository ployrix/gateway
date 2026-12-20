//! What a check reports: one [`Finding`] per thing looked at, collected in
//! a [`Report`] with a stable JSON form (`schema` names its version).

use serde::Serialize;

/// The version of the JSON report. Fields are only ever added within a
/// version; a rename or removal makes a new one.
pub const SCHEMA: &str = "ployrix-doctor/1";

/// Longest text kept in a finding field; longer text is cut with `…`.
pub const MAX_TEXT: usize = 600;

/// How much a finding matters. Ordered from most to least serious.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Broken now or about to break (expired certificate, no healthy
    /// target, invalid document).
    Critical,
    /// Works, but unsafe or fragile (protection off on a public listener,
    /// a certificate that expires within three weeks).
    Warning,
    /// Could be better; nothing is wrong.
    Recommendation,
    /// Looked at and fine.
    Passed,
    /// Could not be determined (not readable, not reachable from here,
    /// not supported on this system).
    Unknown,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::Warning => "WARNING",
            Self::Recommendation => "RECOMMEND",
            Self::Passed => "PASSED",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// What part of the installation a finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Config,
    Tls,
    Dns,
    Http,
    Security,
    Performance,
    Upstream,
    Resources,
    Host,
    Gateway,
}

/// Which concern a check serves; `--security` and `--performance` select
/// by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Area {
    Security,
    Performance,
    Reliability,
}

/// Whether the evidence was measured or the conclusion is a rule of
/// thumb (mixed content and render-blocking are read from the HTML, not
/// from a browser).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    Measured,
    Heuristic,
}

/// A configuration change that would resolve a finding: a JSON pointer
/// into the gateway document and the value to put there. Doctor only ever
/// proposes it (`--fix --dry-run`); applying is the panel's versioned
/// apply (G-DOC-05).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Change {
    pub pointer: String,
    pub value: serde_json::Value,
}

/// One result of one check.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    /// The check's id (`TLS-002`); stable, documented in DOCTOR.md.
    pub id: &'static str,
    pub severity: Severity,
    pub category: Category,
    pub area: Area,
    /// What was looked at: a domain, a listener, an upstream, a file.
    pub subject: String,
    /// One line naming the result.
    pub title: String,
    /// What was observed (never a secret).
    pub evidence: String,
    /// What a healthy installation shows.
    pub expected: String,
    /// Why it matters.
    pub explanation: String,
    /// What to do about it.
    pub fix: String,
    /// Whether [`Finding::changes`] can resolve it.
    pub auto_fix: bool,
    /// What the fix could break.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub risk: String,
    pub basis: Basis,
    /// The proposed configuration change, when there is one.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<Change>,
}

/// Strips control characters (terminal escapes from a remote header, for
/// example) and cuts the text to [`MAX_TEXT`] characters.
pub fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_TEXT));
    for (n, c) in s.chars().enumerate() {
        if n == MAX_TEXT {
            out.push('…');
            break;
        }
        out.push(if c.is_control() { ' ' } else { c });
    }
    out
}

impl Finding {
    /// A finding with the fields every check sets; the rest through the
    /// builder methods.
    pub fn new(
        id: &'static str,
        severity: Severity,
        subject: impl AsRef<str>,
        title: impl AsRef<str>,
    ) -> Self {
        let info = crate::catalog::info(id);
        Self {
            id,
            severity,
            category: info.category,
            area: info.area,
            subject: clean(subject.as_ref()),
            title: clean(title.as_ref()),
            evidence: String::new(),
            expected: String::new(),
            explanation: String::new(),
            fix: String::new(),
            auto_fix: false,
            risk: String::new(),
            basis: info.basis,
            changes: Vec::new(),
        }
    }

    #[must_use]
    pub fn evidence(mut self, s: impl AsRef<str>) -> Self {
        self.evidence = clean(s.as_ref());
        self
    }
    #[must_use]
    pub fn expected(mut self, s: impl AsRef<str>) -> Self {
        self.expected = clean(s.as_ref());
        self
    }
    #[must_use]
    pub fn explain(mut self, s: impl AsRef<str>) -> Self {
        self.explanation = clean(s.as_ref());
        self
    }
    #[must_use]
    pub fn fix(mut self, s: impl AsRef<str>) -> Self {
        self.fix = clean(s.as_ref());
        self
    }
    #[must_use]
    pub fn risk(mut self, s: impl AsRef<str>) -> Self {
        self.risk = clean(s.as_ref());
        self
    }
    #[must_use]
    pub fn heuristic(mut self) -> Self {
        self.basis = Basis::Heuristic;
        self
    }
    /// Proposes `value` at `pointer` (JSON pointer into the document).
    #[must_use]
    pub fn change(mut self, pointer: impl Into<String>, value: serde_json::Value) -> Self {
        self.changes.push(Change {
            pointer: pointer.into(),
            value,
        });
        self.auto_fix = true;
        self
    }
}

/// Counts by severity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub critical: usize,
    pub warning: usize,
    pub recommendation: usize,
    pub passed: usize,
    pub unknown: usize,
}

/// Everything one Doctor run found.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub generated_at_unix: u64,
    /// What was examined: `config` (a file), `gateway` (the admin API),
    /// `host`, `domains`.
    pub sources: Vec<String>,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    /// The configuration changes `--fix --dry-run` proposes (never
    /// applied by Doctor).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<crate::fix::Plan>,
}

/// Exit status for CI: nothing above a recommendation.
pub const EXIT_OK: u8 = 0;
/// At least one warning, no critical finding.
pub const EXIT_WARNING: u8 = 1;
/// At least one critical finding.
pub const EXIT_CRITICAL: u8 = 2;
/// Doctor could not run (bad arguments, unreadable input).
pub const EXIT_ERROR: u8 = 3;

impl Report {
    /// Sorts the findings (most serious first, then by id and subject) and
    /// counts them.
    pub fn new(sources: Vec<String>, mut findings: Vec<Finding>, now_unix: u64) -> Self {
        findings
            .sort_by(|a, b| (a.severity, a.id, &a.subject).cmp(&(b.severity, b.id, &b.subject)));
        let mut summary = Summary::default();
        for f in &findings {
            match f.severity {
                Severity::Critical => summary.critical += 1,
                Severity::Warning => summary.warning += 1,
                Severity::Recommendation => summary.recommendation += 1,
                Severity::Passed => summary.passed += 1,
                Severity::Unknown => summary.unknown += 1,
            }
        }
        Self {
            schema: SCHEMA,
            generated_at_unix: now_unix,
            sources,
            summary,
            findings,
            fix: None,
        }
    }

    /// [`EXIT_CRITICAL`], [`EXIT_WARNING`] or [`EXIT_OK`].
    pub fn exit_code(&self) -> u8 {
        if self.summary.critical > 0 {
            EXIT_CRITICAL
        } else if self.summary.warning > 0 {
            EXIT_WARNING
        } else {
            EXIT_OK
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_cleaned_of_control_characters_and_cut() {
        assert_eq!(clean("a\x1b[31mb\r\nc"), "a [31mb  c");
        let long = "x".repeat(MAX_TEXT + 10);
        let c = clean(&long);
        assert_eq!(c.chars().count(), MAX_TEXT + 1);
        assert!(c.ends_with('…'));
    }

    #[test]
    fn exit_codes_follow_the_worst_finding() {
        let f = |s| Finding::new("CFG-001", s, "x", "y");
        let r = Report::new(vec![], vec![f(Severity::Passed), f(Severity::Unknown)], 0);
        assert_eq!(r.exit_code(), EXIT_OK);
        let r = Report::new(vec![], vec![f(Severity::Recommendation)], 0);
        assert_eq!(r.exit_code(), EXIT_OK);
        let r = Report::new(vec![], vec![f(Severity::Warning), f(Severity::Passed)], 0);
        assert_eq!(r.exit_code(), EXIT_WARNING);
        let r = Report::new(vec![], vec![f(Severity::Warning), f(Severity::Critical)], 0);
        assert_eq!(r.exit_code(), EXIT_CRITICAL);
        assert_eq!(r.findings[0].severity, Severity::Critical, "sorted");
        assert_eq!(r.summary.critical, 1);
        assert_eq!(r.summary.warning, 1);
    }
}
