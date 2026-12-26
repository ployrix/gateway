//! `domain remove`: the way back from `domain add`.

use super::{
    Failure, Opts, apply_plan, compare, current, exit, refuse_masked, server_validate, usage,
};
use crate::client::{Client, sanitize};
use serde_json::json;
use std::io::{BufRead, IsTerminal as _, Read as _, Write as _};

/// Shows what goes with a site, asks, and applies the configuration without
/// it on the version that was looked at.
pub(super) async fn remove(c: &Client, o: &Opts, name: &str) -> Result<u8, Failure> {
    let asks = !o.yes && !o.dry_run;
    if asks && (o.json || !std::io::stdin().is_terminal()) {
        return Err(usage(
            "domain remove: confirm with --yes (or look first with --dry-run)",
        ));
    }
    let (running, have) = current(c).await?;
    let plan =
        crate::domains::removal(&have, name).map_err(|why| Failure(exit::ERROR, sanitize(&why)))?;
    let found = compare(&have, &plan.document);
    refuse_masked(&found)?;
    if let Some(why) = server_validate(c, &plan.document).await? {
        return Err(Failure(exit::INVALID, format!("refused: {why}")));
    }
    let mut notes = plan.notes;
    if asks {
        for note in notes.drain(..) {
            println!("{}", sanitize(&note));
        }
        confirm(&plan.names.join(" and "), &mut std::io::stdin().lock())?;
    }
    let site = plan.names.first().map_or(name, String::as_str);
    let note = format!("domain {} removed", sanitize(site));
    let plan = json!({"valid": true, "version": running, "document": plan.document,
                      "notes": notes, "warnings": [], "changes": found.changes});
    let code = apply_plan(c, o, plan, note).await?;
    if let Some(version) = running.filter(|_| !o.json && !o.dry_run) {
        println!("`ployrix-gateway config rollback {version} --yes` brings it back");
    }
    Ok(code)
}

/// Goes on only after a yes.
fn confirm(names: &str, input: &mut impl BufRead) -> Result<(), Failure> {
    eprint!("Remove {}? [y/N] ", sanitize(names));
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    (input.take(1024).read_line(&mut line))
        .map_err(|e| Failure(exit::ERROR, format!("reading the answer: {e}")))?;
    if ["y", "yes"].contains(&line.trim().to_ascii_lowercase().as_str()) {
        return Ok(());
    }
    Err(Failure(
        exit::ERROR,
        "not confirmed: nothing was removed".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_site_goes_only_after_a_yes() {
        let said = |answer: &[u8]| confirm("a.example", &mut &answer[..]);
        for yes in [&b"y\n"[..], b"Yes\n", b" y"] {
            assert!(said(yes).is_ok(), "{yes:?}");
        }
        for no in [&b"\n"[..], b"", b"n\n", b"yellow\n"] {
            let Err(Failure(code, why)) = said(no) else {
                panic!("{no:?}");
            };
            assert_eq!(code, exit::ERROR);
            assert!(why.contains("nothing was removed"), "{why}");
        }
    }
}
