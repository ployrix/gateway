//! A MaxMind DB (MMDB) writer for tests: IPv4 or IPv6 search trees with a
//! country or an AS number per network, in the layouts the real databases use. Follows
//! the MaxMind DB File Format Specification 2.0 (search tree, 16 zero
//! bytes, data section, metadata marker and metadata map).
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::IpAddr;

/// Where the country code sits in a record.
#[derive(Debug, Clone, Copy)]
pub enum Layout {
    /// `{"country": {"iso_code": "IT"}}` (GeoLite2, DB-IP).
    Country,
    /// `{"registered_country": {"iso_code": "IT"}}` only.
    Registered,
    /// `{"country_code": "IT"}` (IPinfo).
    TopLevel,
    /// A record without any country (`{"continent": {"code": "EU"}}`).
    NoCountry,
    /// `{"autonomous_system_number": 64496}` (GeoLite2 ASN, DB-IP ASN).
    Asn,
    /// `{"asn": "AS64496"}` (IPinfo).
    AsnText,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Child {
    Empty,
    Node(usize),
    Data(usize),
}

#[derive(Debug)]
pub struct Builder {
    ip_version: u16,
    record_size: u16,
    layout: Layout,
    nodes: Vec<[Child; 2]>,
    data: Vec<u8>,
    records: BTreeMap<String, usize>,
    database_type: String,
}

impl Builder {
    pub fn v4() -> Self {
        Self::new(4)
    }

    /// An IPv6 database; IPv4 networks live under `::/96` as in real ones.
    pub fn v6() -> Self {
        Self::new(6)
    }

    fn new(ip_version: u16) -> Self {
        Self {
            ip_version,
            record_size: 24,
            layout: Layout::Country,
            nodes: vec![[Child::Empty; 2]],
            data: Vec::new(),
            records: BTreeMap::new(),
            database_type: "Test-Country".into(),
        }
    }

    pub fn record_size(mut self, bits: u16) -> Self {
        assert!([24, 28, 32].contains(&bits));
        self.record_size = bits;
        self
    }

    pub fn layout(mut self, layout: Layout) -> Self {
        self.layout = layout;
        self
    }

    pub fn database_type(mut self, t: &str) -> Self {
        self.database_type = t.into();
        self
    }

    /// `net/prefix` maps to `code` (an AS number in digits with
    /// [`Layout::Asn`] and [`Layout::AsnText`]). Later, more specific inserts split
    /// earlier ones.
    pub fn network(mut self, net: &str, code: &str) -> Self {
        let (addr, prefix) = net.split_once('/').expect("a/b");
        let addr: IpAddr = addr.parse().expect("address");
        let prefix: usize = prefix.parse().expect("prefix");
        let record = self.record(code);
        let (bits, len): (Vec<bool>, usize) = match (addr, self.ip_version) {
            (IpAddr::V4(a), 4) => (bits_of(&a.octets()), prefix),
            (IpAddr::V4(a), 6) => {
                let mut b = vec![false; 96];
                b.extend(bits_of(&a.octets()));
                (b, 96 + prefix)
            }
            (IpAddr::V6(a), 6) => (bits_of(&a.octets()), prefix),
            _ => panic!("address family does not fit the database"),
        };
        self.insert(&bits[..len], record);
        self
    }

    fn record(&mut self, code: &str) -> usize {
        let layout = self.layout;
        if let Some(o) = self.records.get(code) {
            return *o;
        }
        let offset = self.data.len();
        match layout {
            Layout::Country => map(
                &mut self.data,
                &[("country", &|d| {
                    map(d, &[("iso_code", &|d| string(d, code))])
                })],
            ),
            Layout::Registered => map(
                &mut self.data,
                &[("registered_country", &|d| {
                    map(d, &[("iso_code", &|d| string(d, code))])
                })],
            ),
            Layout::Asn => map(
                &mut self.data,
                &[
                    ("autonomous_system_number", &|d| {
                        uint(d, 6, code.parse().expect("an AS number"));
                    }),
                    ("autonomous_system_organization", &|d| string(d, "Test")),
                ],
            ),
            Layout::AsnText => map(
                &mut self.data,
                &[("asn", &|d| string(d, &format!("AS{code}")))],
            ),
            Layout::TopLevel => map(&mut self.data, &[("country_code", &|d| string(d, code))]),
            Layout::NoCountry => map(
                &mut self.data,
                &[("continent", &|d| map(d, &[("code", &|d| string(d, code))]))],
            ),
        }
        self.records.insert(code.to_owned(), offset);
        offset
    }

    fn insert(&mut self, bits: &[bool], record: usize) {
        let mut node = 0;
        for (i, bit) in bits.iter().enumerate() {
            let side = usize::from(*bit);
            let last = i + 1 == bits.len();
            match (self.nodes[node][side], last) {
                (_, true) => {
                    self.nodes[node][side] = Child::Data(record);
                    return;
                }
                (Child::Node(n), false) => node = n,
                (existing, false) => {
                    // Split: the new node inherits what was there.
                    self.nodes.push([existing; 2]);
                    let n = self.nodes.len() - 1;
                    self.nodes[node][side] = Child::Node(n);
                    node = n;
                }
            }
        }
    }

    pub fn build(self) -> Vec<u8> {
        let node_count = self.nodes.len();
        let value = |c: Child| -> u64 {
            match c {
                Child::Empty => node_count as u64,
                Child::Node(n) => n as u64,
                Child::Data(o) => (node_count + 16 + o) as u64,
            }
        };
        let mut out = Vec::new();
        for [l, r] in &self.nodes {
            let (l, r) = (value(*l), value(*r));
            match self.record_size {
                24 => {
                    out.extend_from_slice(&l.to_be_bytes()[5..]);
                    out.extend_from_slice(&r.to_be_bytes()[5..]);
                }
                28 => {
                    out.extend_from_slice(&l.to_be_bytes()[5..]);
                    out.push((((l >> 24) as u8 & 0x0F) << 4) | ((r >> 24) as u8 & 0x0F));
                    out.extend_from_slice(&r.to_be_bytes()[5..]);
                }
                _ => {
                    out.extend_from_slice(&l.to_be_bytes()[4..]);
                    out.extend_from_slice(&r.to_be_bytes()[4..]);
                }
            }
        }
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&self.data);
        out.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
        map(
            &mut out,
            &[
                ("binary_format_major_version", &|d| uint(d, 5, 2)),
                ("binary_format_minor_version", &|d| uint(d, 5, 0)),
                ("build_epoch", &|d| uint(d, 9, 1_700_000_000)),
                ("database_type", &|d| string(d, &self.database_type)),
                ("description", &|d| {
                    map(d, &[("en", &|d| string(d, "ployrix test database"))])
                }),
                ("ip_version", &|d| uint(d, 5, u64::from(self.ip_version))),
                ("languages", &|d| {
                    control(d, 11, 1);
                    string(d, "en");
                }),
                ("node_count", &|d| uint(d, 6, node_count as u64)),
                ("record_size", &|d| uint(d, 5, u64::from(self.record_size))),
            ],
        );
        out
    }
}

fn bits_of(bytes: &[u8]) -> Vec<bool> {
    bytes
        .iter()
        .flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1 == 1))
        .collect()
}

/// A control byte (and extended type byte, size bytes).
fn control(out: &mut Vec<u8>, ty: u8, size: usize) {
    let (t, ext) = if ty > 7 {
        (0, Some(ty - 7))
    } else {
        (ty, None)
    };
    let (small, extra): (u8, Vec<u8>) = match size {
        0..=28 => (size as u8, vec![]),
        29..=284 => (29, vec![(size - 29) as u8]),
        _ => panic!("test records stay small"),
    };
    out.push((t << 5) | small);
    if let Some(e) = ext {
        out.push(e);
    }
    out.extend(extra);
}

fn string(out: &mut Vec<u8>, s: &str) {
    control(out, 2, s.len());
    out.extend_from_slice(s.as_bytes());
}

/// Unsigned integer of type `ty` (5 = u16, 6 = u32, 9 = u64), shortest form.
fn uint(out: &mut Vec<u8>, ty: u8, v: u64) {
    let bytes = v.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    control(out, ty, 8 - skip);
    out.extend_from_slice(&bytes[skip..]);
}

type Writer<'a> = &'a dyn Fn(&mut Vec<u8>);

fn map(out: &mut Vec<u8>, entries: &[(&str, Writer<'_>)]) {
    control(out, 7, entries.len());
    for (k, v) in entries {
        string(out, k);
        v(out);
    }
}
