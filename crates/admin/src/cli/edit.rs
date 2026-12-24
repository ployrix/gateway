//! Commands that change one object of the running configuration: a route
//! or an upstream, a route's retry or mirror policy. Each reads the
//! running document and its version, changes only that object, shows the
//! difference, has the server validate the result and applies it as a new
//! version on the version it read (a change made in between is refused
//! with exit 4, never overwritten).

use super::{
    Failure, Opts, current, diff, exit, plain, print_changes, read_doc, server_validate, set_name,
    usage,
};
use crate::client::{Client, json_line, sanitize};
use http::Method;
use serde_json::{Map, Value, json};
use std::path::Path;

/// The two lists of the document whose objects these commands edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Route,
    Upstream,
}

impl Kind {
    fn key(self) -> &'static str {
        match self {
            Kind::Route => "routes",
            Kind::Upstream => "upstreams",
        }
    }
    fn word(self) -> &'static str {
        match self {
            Kind::Route => "route",
            Kind::Upstream => "upstream",
        }
    }
}

fn position(doc: &Value, kind: Kind, id: &str) -> Option<usize> {
    doc[kind.key()]
        .as_array()?
        .iter()
        .position(|x| x["id"].as_str() == Some(id))
}

fn missing(kind: Kind, id: &str) -> Failure {
    Failure(
        exit::ERROR,
        format!(
            "there is no {} {} in the running configuration",
            kind.word(),
            sanitize(id)
        ),
    )
}

/// Applies `change` to a copy of the running document and applies the
/// copy as a new version (or only shows it with `--dry-run`).
async fn edit(
    c: &Client,
    o: &Opts,
    note: String,
    change: impl FnOnce(&mut Value) -> Result<(), Failure>,
) -> Result<u8, Failure> {
    let (running, have) = current(c).await?;
    if o.base.is_some() && o.base != running {
        return Err(Failure(
            exit::CONFLICT,
            format!(
                "the running configuration is version {}, not {}",
                running.map_or("none".into(), |v| v.to_string()),
                o.base.unwrap_or_default()
            ),
        ));
    }
    if !have.is_object() {
        return Err(Failure(
            exit::ERROR,
            "no configuration is applied yet; apply one with `config apply`".into(),
        ));
    }
    let mut want = have.clone();
    change(&mut want)?;
    let changes = diff(&have, &want);
    if changes.is_empty() {
        if o.json {
            println!(
                "{}",
                json_line(&json!({"ok": true, "changes": 0, "version": running}))
            );
        } else {
            println!("nothing to change");
        }
        return Ok(exit::OK);
    }
    if let Some(e) = server_validate(c, &want).await? {
        return Err(Failure(exit::INVALID, format!("refused: {e}")));
    }
    if o.dry_run {
        super::dry_apply(c, &want, running).await?;
        print_changes(o, running, &changes);
        if !o.json {
            println!("dry run: nothing applied");
        }
        return Ok(exit::OK);
    }
    if !o.json {
        print_changes(o, running, &changes);
    }
    let note = o.note.clone().unwrap_or(note);
    let r = c
        .ok(
            Method::PUT,
            "/api/v1/config",
            Some(&json!({"document": want, "base": running, "note": note})),
        )
        .await?;
    if o.json {
        println!(
            "{}",
            json!({"ok": true, "version": r["version"], "changes": changes})
        );
    } else {
        println!(
            "applied {} change(s) as version {}",
            changes.len(),
            plain(&r["version"])
        );
    }
    Ok(exit::OK)
}

/// `route show` / `upstream show`: the object as the document holds it.
pub(super) async fn show(c: &Client, kind: Kind, id: &str) -> Result<u8, Failure> {
    let (_, doc) = current(c).await?;
    let i = position(&doc, kind, id).ok_or_else(|| missing(kind, id))?;
    let text = serde_json::to_string_pretty(&doc[kind.key()][i])
        .map_err(|e| Failure(exit::ERROR, e.to_string()))?;
    println!("{}", sanitize_lines(&text));
    Ok(exit::OK)
}

/// Keeps line breaks (pretty JSON) while removing every other control
/// character the document could carry.
fn sanitize_lines(s: &str) -> String {
    s.split('\n').map(sanitize).collect::<Vec<_>>().join("\n")
}

/// `route put` / `upstream put`: creates the object, or replaces it, from
/// a JSON file. The id on the command line wins; a file naming another id
/// is refused rather than silently renamed.
pub(super) async fn put(
    c: &Client,
    o: &Opts,
    kind: Kind,
    id: &str,
    file: &Path,
) -> Result<u8, Failure> {
    let id = set_name(id)?;
    let mut obj = read_doc(file)?;
    let Some(map) = obj.as_object_mut() else {
        return Err(Failure(
            exit::INVALID,
            format!("{}: a JSON object (one {})", file.display(), kind.word()),
        ));
    };
    match map.get("id").and_then(Value::as_str) {
        Some(other) if other != id => {
            return Err(Failure(
                exit::USAGE,
                format!(
                    "{} names {} {}, not {id}",
                    file.display(),
                    kind.word(),
                    sanitize(other)
                ),
            ));
        }
        _ => {
            map.insert("id".into(), Value::String(id.to_owned()));
        }
    }
    edit(
        c,
        o,
        format!("{} {id} from {}", kind.word(), file.display()),
        |doc| {
            let list = doc
                .as_object_mut()
                .map(|d| d.entry(kind.key()).or_insert_with(|| json!([])))
                .and_then(Value::as_array_mut)
                .ok_or_else(|| Failure(exit::ERROR, format!("{} is not a list", kind.key())))?;
            match list.iter().position(|x| x["id"].as_str() == Some(id)) {
                Some(i) => list[i] = obj,
                None => list.push(obj),
            }
            Ok(())
        },
    )
    .await
}

/// `route delete` / `upstream delete`: removes the object. The server
/// refuses a document whose routes still name a removed upstream.
pub(super) async fn delete(c: &Client, o: &Opts, kind: Kind, id: &str) -> Result<u8, Failure> {
    let id = set_name(id)?;
    if !o.yes && !o.dry_run {
        return Err(usage(&format!(
            "{} delete: confirm with --yes (or look first with --dry-run)",
            kind.word()
        )));
    }
    edit(c, o, format!("{} {id} removed", kind.word()), |doc| {
        let i = position(doc, kind, id).ok_or_else(|| missing(kind, id))?;
        if let Some(list) = doc[kind.key()].as_array_mut() {
            list.remove(i);
        }
        Ok(())
    })
    .await
}

/// The route object to change, or a failure naming it.
fn route_mut<'a>(doc: &'a mut Value, id: &str) -> Result<&'a mut Map<String, Value>, Failure> {
    let i = position(doc, Kind::Route, id).ok_or_else(|| missing(Kind::Route, id))?;
    doc["routes"][i]
        .as_object_mut()
        .ok_or_else(|| missing(Kind::Route, id))
}

/// `route retries`: sets the route's retry policy from the options,
/// keeping the fields the options leave out; `--off` removes it.
pub(super) async fn retries(c: &Client, o: &Opts, id: &str) -> Result<u8, Failure> {
    let id = set_name(id)?;
    let fields = retry_fields(o);
    if o.off && !fields.is_empty() {
        return Err(usage("route retries: --off takes no other policy option"));
    }
    if !o.off && fields.is_empty() {
        return Err(usage(
            "route retries <route> --attempts <2-5> [--methods <list>] [--statuses <list>] \
             [--per-try-timeout <ms>] [--on-timeout] [--deadline <ms>] | --off",
        ));
    }
    let note = if o.off {
        format!("route {id}: retries off")
    } else {
        format!("route {id}: retries")
    };
    edit(c, o, note, |doc| {
        let route = route_mut(doc, id)?;
        if o.off {
            route.remove("retry");
            return Ok(());
        }
        let mut policy = match route.get("retry") {
            Some(Value::Object(m)) => m.clone(),
            _ => Map::new(),
        };
        if !policy.contains_key("attempts") && o.attempts.is_none() {
            return Err(usage("route retries: a new policy needs --attempts <2-5>"));
        }
        policy.extend(fields);
        route.insert("retry".into(), Value::Object(policy));
        Ok(())
    })
    .await
}

fn retry_fields(o: &Opts) -> Map<String, Value> {
    let mut m = Map::new();
    if let Some(n) = o.attempts {
        m.insert("attempts".into(), json!(n));
    }
    if !o.methods.is_empty() {
        m.insert("methods".into(), json!(o.methods));
    }
    if !o.statuses.is_empty() {
        m.insert("statuses".into(), json!(o.statuses));
    }
    if let Some(ms) = o.per_try_timeout {
        m.insert("per_try_timeout_ms".into(), json!(ms));
    }
    if let Some(ms) = o.deadline {
        m.insert("deadline_ms".into(), json!(ms));
    }
    if o.on_timeout {
        m.insert("on_timeout".into(), json!(true));
    }
    m
}

/// `route mirror`: copies sampled requests of the route to a second
/// upstream, keeping the fields the options leave out; `--off` stops it.
pub(super) async fn mirror(c: &Client, o: &Opts, id: &str) -> Result<u8, Failure> {
    let id = set_name(id)?;
    let fields = mirror_fields(o);
    if o.off && !fields.is_empty() {
        return Err(usage("route mirror: --off takes no other policy option"));
    }
    if !o.off && fields.is_empty() {
        return Err(usage(
            "route mirror <route> --upstream <id> --percent <1-100> [--methods <list>] \
             [--allow-writes] [--body] [--include-query] | --off",
        ));
    }
    let note = match (&o.upstream, o.off) {
        (_, true) => format!("route {id}: mirror off"),
        (Some(u), false) => format!("route {id}: mirror to {}", sanitize(u)),
        (None, false) => format!("route {id}: mirror"),
    };
    edit(c, o, note, |doc| {
        let route = route_mut(doc, id)?;
        if o.off {
            route.remove("mirror");
            return Ok(());
        }
        let mut policy = match route.get("mirror") {
            Some(Value::Object(m)) => m.clone(),
            _ => Map::new(),
        };
        if !policy.contains_key("upstream") && o.upstream.is_none()
            || !policy.contains_key("percent") && o.percent.is_none()
        {
            return Err(usage(
                "route mirror: a new mirror needs --upstream <id> and --percent <1-100>",
            ));
        }
        policy.extend(fields);
        route.insert("mirror".into(), Value::Object(policy));
        Ok(())
    })
    .await
}

fn mirror_fields(o: &Opts) -> Map<String, Value> {
    let mut m = Map::new();
    if let Some(u) = &o.upstream {
        m.insert("upstream".into(), json!(u));
    }
    if let Some(p) = o.percent {
        m.insert("percent".into(), json!(p));
    }
    if !o.methods.is_empty() {
        m.insert("methods".into(), json!(o.methods));
    }
    if o.allow_writes {
        m.insert("allow_writes".into(), json!(true));
    }
    if o.body {
        m.insert("body".into(), json!(true));
    }
    if o.include_query {
        m.insert("include_query".into(), json!(true));
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_options_become_only_the_fields_given() {
        let o = Opts {
            attempts: Some(3),
            statuses: vec![502, 503],
            on_timeout: true,
            ..Opts::default()
        };
        assert_eq!(
            Value::Object(retry_fields(&o)),
            json!({"attempts": 3, "statuses": [502, 503], "on_timeout": true})
        );
        let o = Opts {
            upstream: Some("next".into()),
            percent: Some(10),
            methods: vec!["GET".into()],
            ..Opts::default()
        };
        assert_eq!(
            Value::Object(mirror_fields(&o)),
            json!({"upstream": "next", "percent": 10, "methods": ["GET"]})
        );
        assert!(retry_fields(&Opts::default()).is_empty());
        assert!(mirror_fields(&Opts::default()).is_empty());
    }

    #[test]
    fn objects_are_found_by_id() {
        let doc = json!({"routes": [{"id": "a"}, {"id": "b"}], "upstreams": []});
        assert_eq!(position(&doc, Kind::Route, "b"), Some(1));
        assert_eq!(position(&doc, Kind::Route, "c"), None);
        assert_eq!(position(&doc, Kind::Upstream, "a"), None);
        assert_eq!(
            sanitize_lines("{\n  \"a\u{1b}[31m\": 1\n}"),
            "{\n  \"a [31m\": 1\n}"
        );
    }
}
