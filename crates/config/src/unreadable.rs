//! What is said about a document that is not one of the schema.

/// What is wrong with `document`, and where in it. The value that does not
/// fit is left out: it can be a password that stands in the wrong place, and
/// what is said here goes to logs.
pub fn unreadable(e: &serde_json::Error, document: &[u8]) -> String {
    let said = without_value(&e.to_string());
    match place(document, e.line(), e.column()).filter(|p| e.is_data() && !p.is_empty()) {
        Some(place) => format!("{said}, in {place}"),
        None => said,
    }
}

/// `invalid type: string "hunter2", expected a map` without the text, or
/// without the number. (A number that is out of range is no secret.)
fn without_value(said: &str) -> String {
    let find = |kind: &str| said.find(kind).map(|at| at + kind.len());
    let text = find("invalid type: string ").or_else(|| find("invalid value: string "));
    let number = find("invalid type: integer ").or_else(|| find("invalid type: floating point "));
    let end = match (text, number) {
        (Some(at), _) => end_of_text(&said.as_bytes()[at..]).map(|len| (at, len)),
        (_, Some(at)) => (said[at..].strip_prefix('`'))
            .and_then(|rest| rest.find('`'))
            .map(|len| (at, len + 2)),
        _ => None,
    };
    match end {
        // (With the space before it.)
        Some((at, len)) => format!("{}{}", &said[..at - 1], &said[at + len..]),
        None => said.to_owned(),
    }
}

/// How long the quoted text is that `bytes` start with, quotes included.
fn end_of_text(bytes: &[u8]) -> Option<usize> {
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let mut at = 1;
    loop {
        match bytes.get(at)? {
            b'"' => return Some(at + 1),
            b'\\' => at += 2,
            _ => at += 1,
        }
    }
}

/// How far a reader that stopped at `line` and `column` had got, written as
/// the checks of a document write a place: `routes[0].middlewares`.
fn place(document: &[u8], line: usize, column: usize) -> Option<String> {
    enum Step {
        Key(String),
        Item(usize),
    }
    let lines = document.split_inclusive(|b| *b == b'\n');
    let before: usize = lines.take(line.checked_sub(1)?).map(<[u8]>::len).sum();
    let end = before + column;
    let mut steps: Vec<Step> = Vec::new();
    let mut at = 0;
    while at < end {
        match document.get(at)? {
            b'{' => steps.push(Step::Key(String::new())),
            b'[' => steps.push(Step::Item(0)),
            b'}' | b']' => drop(steps.pop()),
            b',' => {
                if let Some(Step::Item(n)) = steps.last_mut() {
                    *n += 1;
                }
            }
            b'"' => {
                let len = end_of_text(&document[at..])?;
                let (text, rest) = document[at..].split_at(len);
                let next = rest.iter().find(|b| !b.is_ascii_whitespace());
                if let (Some(Step::Key(key)), Some(b':')) = (steps.last_mut(), next) {
                    *key = serde_json::from_slice(text).ok()?;
                }
                at += len - 1;
            }
            _ => {}
        }
        at += 1;
    }
    let mut place = String::new();
    for step in steps {
        match step {
            Step::Key(key) if key.is_empty() => {}
            Step::Key(key) if place.is_empty() => place = key,
            Step::Key(key) => place = place + "." + &key,
            Step::Item(n) => place = format!("{place}[{n}]"),
        }
    }
    Some(place)
}
