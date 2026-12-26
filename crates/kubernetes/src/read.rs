//! An object of the cluster as it is kept here.
//!
//! `spec` and `status` stay the text they came as. A tree of values takes
//! about twenty-five times that, and there are hundreds of objects in one
//! answer of the API server and all of them in the store. A translation
//! reads each `spec` into its own type anyway. Of the metadata there is what
//! is used.

use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};
use kube::Resource;
use kube::api::ApiResource;
use kube::core::DynamicResourceScope;
use serde::de::{DeserializeOwned, DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Read {
    #[serde(default, deserialize_with = "metadata")]
    pub metadata: ObjectMeta,
    #[serde(default)]
    spec: Text,
    #[serde(default)]
    status: Text,
}

impl Read {
    pub fn spec<S: DeserializeOwned>(&self) -> serde_json::Result<S> {
        serde_json::from_str(self.spec.get())
    }

    /// Null without one.
    pub fn status(&self) -> Value {
        serde_json::from_str(self.status.get()).unwrap_or_default()
    }

    /// How long both are.
    pub fn len(&self) -> (usize, usize) {
        (self.spec.0.len(), self.status.0.len())
    }
}

/// Any JSON value as text; empty for one that is not there. Not serde_json's
/// `RawValue`, which cannot be read from an event whose type comes last.
#[derive(Debug, Clone, Default)]
struct Text(Box<str>);

impl Text {
    fn get(&self) -> &str {
        if self.0.is_empty() { "null" } else { &self.0 }
    }
}

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut text = String::new();
        Write(&mut text).deserialize(d)?;
        Ok(Self(text.into()))
    }
}

/// Writes the value that is read next.
struct Write<'a>(&'a mut String);

impl Write<'_> {
    fn put<E: Error>(self, v: impl serde::Serialize) -> Result<(), E> {
        *self.0 += &serde_json::to_string(&v).map_err(E::custom)?;
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for Write<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Write<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: Error>(self) -> Result<(), E> {
        self.put(())
    }

    fn visit_bool<E: Error>(self, v: bool) -> Result<(), E> {
        self.put(v)
    }

    fn visit_i64<E: Error>(self, v: i64) -> Result<(), E> {
        self.put(v)
    }

    fn visit_u64<E: Error>(self, v: u64) -> Result<(), E> {
        self.put(v)
    }

    fn visit_f64<E: Error>(self, v: f64) -> Result<(), E> {
        self.put(v)
    }

    fn visit_str<E: Error>(self, v: &str) -> Result<(), E> {
        self.put(v)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut all: A) -> Result<(), A::Error> {
        self.0.push('[');
        while all.next_element_seed(Write(self.0))?.is_some() {
            self.0.push(',');
        }
        close(self.0, ']');
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut all: A) -> Result<(), A::Error> {
        self.0.push('{');
        while all.next_key_seed(Write(self.0))?.is_some() {
            self.0.push(':');
            all.next_value_seed(Write(self.0))?;
            self.0.push(',');
        }
        close(self.0, '}');
        Ok(())
    }
}

/// Ends a list, in place of the comma after its last entry.
fn close(text: &mut String, with: char) {
    if text.ends_with(',') {
        text.pop();
    }
    text.push(with);
}

fn metadata<'de, D: Deserializer<'de>>(d: D) -> Result<ObjectMeta, D::Error> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Used {
        name: Option<String>,
        namespace: Option<String>,
        uid: Option<String>,
        resource_version: Option<String>,
        generation: Option<i64>,
        creation_timestamp: Option<Time>,
        labels: Option<BTreeMap<String, String>>,
        annotations: Option<BTreeMap<String, String>>,
    }
    let m = Used::deserialize(d)?;
    Ok(ObjectMeta {
        name: m.name,
        namespace: m.namespace,
        uid: m.uid,
        resource_version: m.resource_version,
        generation: m.generation,
        creation_timestamp: m.creation_timestamp,
        labels: m.labels,
        annotations: m.annotations,
        ..ObjectMeta::default()
    })
}

impl Resource for Read {
    type DynamicType = ApiResource;
    type Scope = DynamicResourceScope;

    fn group(t: &ApiResource) -> Cow<'_, str> {
        t.group.as_str().into()
    }

    fn version(t: &ApiResource) -> Cow<'_, str> {
        t.version.as_str().into()
    }

    fn kind(t: &ApiResource) -> Cow<'_, str> {
        t.kind.as_str().into()
    }

    fn api_version(t: &ApiResource) -> Cow<'_, str> {
        t.api_version.as_str().into()
    }

    fn plural(t: &ApiResource) -> Cow<'_, str> {
        t.plural.as_str().into()
    }

    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }

    fn meta_mut(&mut self) -> &mut ObjectMeta {
        &mut self.metadata
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kube::core::{ObjectList, WatchEvent};

    const OBJECT: &str = r#"{"apiVersion":"x/v1","kind":"X","metadata":{"name":"a","namespace":"n","uid":"1",
        "resourceVersion":"7","generation":2,"creationTimestamp":"2026-01-01T00:00:00Z","annotations":{"k":"v"},
        "managedFields":[{"fieldsV1":{"f:spec":{}}}]},"spec":{"a":[1, "ü\n"]},"status":{"ok":true},"other":[{}]}"#;

    fn is_it(o: &Read) {
        assert_eq!(o.metadata.name.as_deref(), Some("a"));
        assert_eq!(o.metadata.resource_version.as_deref(), Some("7"));
        assert_eq!(o.metadata.generation, Some(2));
        assert!(o.metadata.creation_timestamp.is_some());
        assert!(o.metadata.managed_fields.is_none());
        assert_eq!(o.metadata.annotations.as_ref().unwrap()["k"], "v");
        let spec: Value = o.spec().expect("spec");
        assert_eq!(spec["a"][1], "ü\n");
        assert_eq!(o.status()["ok"], true);
    }

    /// In all ways the API server sends it.
    #[test]
    fn an_object_is_read_alone_in_lists_and_in_events() {
        is_it(&serde_json::from_str(OBJECT).expect("object"));
        let list = format!(
            r#"{{"kind":"XList","apiVersion":"x/v1","metadata":{{"resourceVersion":"9"}},"items":[{OBJECT},{OBJECT}]}}"#
        );
        let list: ObjectList<Read> = serde_json::from_str(&list).expect("list");
        list.items.iter().for_each(is_it);
        assert_eq!(list.items.len(), 2);
        // Go writes the type first; the other way round is valid too.
        for event in [
            format!(r#"{{"type":"MODIFIED","object":{OBJECT}}}"#),
            format!(r#"{{"object":{OBJECT},"type":"MODIFIED"}}"#),
        ] {
            match serde_json::from_str(&event) {
                Ok(WatchEvent::Modified(o)) => is_it(&o),
                other => panic!("{event}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_value_is_kept_as_it_was() {
        for text in [
            "null",
            "true",
            "-7",
            "18446744073709551615",
            "0.5",
            r#""a\"\\\n\u0007ü,""#,
            "[]",
            "{}",
            r#"[[],{},",",[1,{"a":null,"b,":[",",{}]}]]"#,
            r#"{"a":{"b":{"c":[1,2]}},"d":","}"#,
        ] {
            let o: Read = serde_json::from_str(&format!(r#"{{"spec":{text}}}"#)).expect(text);
            let (is, was): (Value, Value) = (o.spec().unwrap(), text.parse().unwrap());
            assert_eq!(is, was);
            assert_eq!(o.spec.get(), text);
        }
        // Deeper than any object, and no end of the stack.
        let deep = format!(r#"{{"spec":{}"#, "[".repeat(100_000));
        assert!(serde_json::from_str::<Read>(&deep).is_err());
    }

    #[test]
    fn what_is_not_there_is_null() {
        for text in [
            r#"{"metadata":{"name":"a"}}"#,
            r#"{"metadata":{"name":"a"},"spec":null,"status":null}"#,
        ] {
            let o: Read = serde_json::from_str(text).expect("object");
            assert!(o.status().is_null());
            assert_eq!(o.spec::<Option<String>>().expect("null"), None);
        }
    }
}
