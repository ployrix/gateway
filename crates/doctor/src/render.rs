//! The report for people (a table) and for programs (JSON).

use crate::finding::{Report, Severity};

/// The report as indented JSON (schema `ployrix-doctor/1`).
pub fn json(r: &Report) -> String {
    serde_json::to_string_pretty(r).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"))
}

fn pad(s: &str, w: usize) -> String {
    let n = s.chars().count();
    if n >= w {
        let mut t: String = s.chars().take(w.saturating_sub(1)).collect();
        t.push('…');
        t
    } else {
        format!("{s}{}", " ".repeat(w - n))
    }
}

/// A table of the findings; passed ones only with `verbose`.
pub fn table(r: &Report, verbose: bool) -> String {
    let mut s = format!("Ployrix Doctor: {}\n\n", r.sources.join(", "));
    s.push_str(&format!(
        "{} {} {} {}\n",
        pad("SEVERITY", 10),
        pad("CHECK", 9),
        pad("SUBJECT", 34),
        "FINDING"
    ));
    let mut hidden = 0;
    for f in &r.findings {
        if f.severity == Severity::Passed && !verbose {
            hidden += 1;
            continue;
        }
        s.push_str(&format!(
            "{} {} {} {}\n",
            pad(f.severity.label(), 10),
            pad(f.id, 9),
            pad(&f.subject, 34),
            f.title
        ));
        if matches!(f.severity, Severity::Passed) {
            continue;
        }
        let ind = " ".repeat(21);
        for (k, v) in [
            ("evidence", &f.evidence),
            ("expected", &f.expected),
            ("fix", &f.fix),
            ("risk", &f.risk),
        ] {
            if !v.is_empty() {
                s.push_str(&format!("{ind}{k}: {v}\n"));
            }
        }
        if f.basis == crate::finding::Basis::Heuristic {
            s.push_str(&format!(
                "{ind}(heuristic: read from the response, not measured in a browser)\n"
            ));
        }
        if f.auto_fix {
            s.push_str(&format!(
                "{ind}(a configuration change is proposed: --fix --dry-run)\n"
            ));
        }
    }
    let m = &r.summary;
    s.push_str(&format!(
        "\n{} critical, {} warning, {} recommendation, {} passed, {} unknown",
        m.critical, m.warning, m.recommendation, m.passed, m.unknown
    ));
    if hidden > 0 {
        s.push_str(&format!(
            " ({hidden} passed not shown; --verbose shows them)"
        ));
    }
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Finding, Report};

    #[test]
    fn the_table_hides_passed_checks_unless_verbose() {
        let r = Report::new(
            vec!["config (t.json)".into()],
            vec![
                Finding::new("CFG-003", Severity::Warning, "limits.protection", "off")
                    .evidence("e")
                    .fix("f"),
                Finding::new("CFG-001", Severity::Passed, "t.json", "valid"),
            ],
            0,
        );
        let t = table(&r, false);
        assert!(
            t.contains("WARNING") && t.contains("evidence: e") && t.contains("fix: f"),
            "{t}"
        );
        assert!(!t.contains("valid\n"), "{t}");
        assert!(t.contains("1 passed not shown"));
        assert!(table(&r, true).contains("valid"));
        let j: serde_json::Value = serde_json::from_str(&json(&r)).expect("json");
        assert_eq!(j["schema"], "ployrix-doctor/1");
        assert_eq!(j["findings"][0]["id"], "CFG-003");
        assert_eq!(j["summary"]["warning"], 1);
    }
}
