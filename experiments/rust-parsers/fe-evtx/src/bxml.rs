#![allow(dead_code)]
//! Binary XML used inside EVTX event records.
//!
//! Token values, template instances, substitutions, and value types follow
//! the published EVTX binary-XML description. Name offsets are chunk-relative.

#![forbid(unsafe_code)]

use super::{filetime_value, sid_string, systemtime_value, Error};
use encoding_rs::WINDOWS_1252;
use serde_json::{Map, Number, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Cap nesting so recursive BXML (and ASan-inflated frames) cannot overflow.
const MAX_DEPTH: u8 = 24;
const MAX_VALUES: usize = 4096;
const MAX_CHARS: usize = 1_000_000;

struct Cur<'a> {
    chunk: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Cur<'a> {
    fn remaining(&self) -> usize {
        self.end.saturating_sub(self.pos)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        if self.pos >= self.end || self.pos >= self.chunk.len() {
            return Err(Error::Truncated(self.pos));
        }
        let b = self.chunk[self.pos];
        self.pos += 1;
        Ok(b)
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.remaining() || self.pos + n > self.chunk.len() {
            return Err(Error::Truncated(self.pos));
        }
        let s = &self.chunk[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
}

#[derive(Clone, Debug)]
enum Leaf {
    Scalar(Scalar),
    Slot { index: u16, optional: bool },
}

#[derive(Clone, Debug)]
enum Scalar {
    Null,
    Str(String),
    I64(i64),
    U64(u64),
    F64(f64),
    Bool(bool),
    List(Vec<Scalar>),
}

#[derive(Clone, Debug)]
struct Node {
    name: String,
    attrs: Vec<(String, Leaf)>,
    texts: Vec<Leaf>,
    children: Vec<Node>,
}

enum Held {
    Ready(Scalar),
    Xml { at: usize, len: usize },
}

pub(crate) struct Cache {
    templates: HashMap<usize, Arc<Vec<Node>>>,
    /// Template definition offsets currently being built — breaks cycles.
    building: HashSet<usize>,
    names: HashMap<usize, String>,
    timestamp_micros: bool,
}

impl Cache {
    pub(crate) fn new(timestamp_micros: bool) -> Self {
        Self {
            templates: HashMap::new(),
            building: HashSet::new(),
            names: HashMap::new(),
            timestamp_micros,
        }
    }
}

struct RawVal {
    kind: u8,
    at: usize,
    len: usize,
}

enum Resolved {
    Drop,
    Text(Scalar),
    Nodes(Vec<Node>),
}

pub(crate) fn write_record_json(
    chunk: &[u8],
    xml_at: usize,
    xml_end: usize,
    cache: &mut Cache,
    out: &mut String,
) -> Result<(), Error> {
    out.push('{');
    let mut cur = Cur {
        chunk,
        pos: xml_at,
        end: xml_end.min(chunk.len()),
    };
    let mut keys = Vec::new();
    let mut first = true;
    write_sequence(&mut cur, 0, false, cache, out, &mut keys, &mut first)?;
    if first {
        return Err(Error::Empty);
    }
    out.push('}');
    Ok(())
}

fn write_sequence(
    cur: &mut Cur<'_>,
    depth: u8,
    in_sub: bool,
    cache: &mut Cache,
    out: &mut String,
    keys: &mut Vec<String>,
    first: &mut bool,
) -> Result<(), Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Limit);
    }
    while cur.pos < cur.end {
        let token = cur.u8()?;
        match token {
            0x00 | 0x04 => break,
            0x0f => {
                let _ = cur.u8()?;
                let _ = cur.u8()?;
                let _ = cur.u8()?;
            }
            0x0c => {
                let _marker = cur.u8()?;
                let _id = cur.u32()?;
                let def_at = cur.u32()? as usize;
                let next = depth.saturating_add(1);
                let shape = load_shape(cur, def_at, next, cache)?;
                let raws = read_raws(cur)?;
                for node in shape.iter() {
                    write_elem(out, node, &raws, cur.chunk, cache, keys, first, next)?;
                }
            }
            0x01 | 0x41 => {
                if let Some(node) = element(cur, token, depth, in_sub, cache)? {
                    write_elem(out, &node, &[], cur.chunk, cache, keys, first, depth)?;
                }
            }
            _ => return Err(Error::BadToken(token, cur.pos)),
        }
    }
    Ok(())
}

fn read_raws(cur: &mut Cur<'_>) -> Result<Vec<RawVal>, Error> {
    let count = cur.u32()? as usize;
    if count > MAX_VALUES {
        return Err(Error::Limit);
    }
    let mut desc = Vec::with_capacity(count);
    for _ in 0..count {
        let size = cur.u16()? as usize;
        let kind = cur.u8()?;
        let _pad = cur.u8()?;
        desc.push((size, kind));
    }
    let mut values = Vec::with_capacity(count);
    for (size, kind) in desc {
        if size > cur.remaining() {
            return Err(Error::Truncated(cur.pos));
        }
        let at = cur.pos;
        let _ = cur.bytes(size)?;
        values.push(RawVal {
            kind,
            at,
            len: size,
        });
    }
    Ok(values)
}

#[allow(clippy::too_many_arguments)]
fn write_elem(
    out: &mut String,
    node: &Node,
    raws: &[RawVal],
    chunk: &[u8],
    cache: &mut Cache,
    keys: &mut Vec<String>,
    first: &mut bool,
    depth: u8,
) -> Result<(), Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Limit);
    }
    if !node_visible(node, raws) {
        return Ok(());
    }
    if node.name == "Data" {
        if let Some(name) = attr_string(node, "Name", raws, chunk) {
            emit_key(out, keys, first, &name);
            write_body(out, node, raws, chunk, cache, depth)?;
            return Ok(());
        }
    }
    if attrs_visible(node, raws) {
        emit_key(out, keys, first, &format!("{}_attributes", node.name));
        out.push('{');
        let mut akeys = Vec::new();
        let mut afirst = true;
        for (name, leaf) in &node.attrs {
            if node.name == "Data" && name == "Name" {
                continue;
            }
            if !leaf_visible(leaf, raws) {
                continue;
            }
            emit_key(out, &mut akeys, &mut afirst, name);
            write_leaf(out, leaf, raws, chunk, cache, depth)?;
        }
        out.push('}');
    }
    if body_visible(node, raws) {
        emit_key(out, keys, first, &node.name);
        write_body(out, node, raws, chunk, cache, depth)?;
    } else if !attrs_visible(node, raws) {
        emit_key(out, keys, first, &node.name);
        out.push_str("null");
    }
    Ok(())
}

fn write_body(
    out: &mut String,
    node: &Node,
    raws: &[RawVal],
    chunk: &[u8],
    cache: &mut Cache,
    depth: u8,
) -> Result<(), Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Limit);
    }
    let xml = node.texts.iter().any(|leaf| leaf_is_xml(leaf, raws));
    let kids = node.children.iter().any(|c| node_visible(c, raws));
    if !xml && !kids {
        let mut parts: Vec<Leaf> = Vec::new();
        for leaf in &node.texts {
            if leaf_visible(leaf, raws) {
                parts.push(leaf.clone());
            }
        }
        match parts.len() {
            0 => out.push_str("null"),
            1 => write_leaf(out, &parts[0], raws, chunk, cache, depth)?,
            _ => {
                let strings = parts.iter().all(|leaf| leaf_is_string(leaf, raws));
                if strings {
                    out.push('"');
                    for leaf in &parts {
                        push_leaf_unquoted(out, leaf, raws, chunk)?;
                    }
                    out.push('"');
                } else {
                    out.push('[');
                    for (i, leaf) in parts.iter().enumerate() {
                        if i > 0 {
                            out.push(',');
                        }
                        write_leaf(out, leaf, raws, chunk, cache, depth)?;
                    }
                    out.push(']');
                }
            }
        }
        return Ok(());
    }
    out.push('{');
    let mut ckeys = Vec::new();
    let mut cfirst = true;
    for child in &node.children {
        write_elem(
            out,
            child,
            raws,
            chunk,
            cache,
            &mut ckeys,
            &mut cfirst,
            depth + 1,
        )?;
    }
    for leaf in &node.texts {
        if leaf_is_xml(leaf, raws) {
            if let Leaf::Slot { index, .. } = leaf {
                if let Some(raw) = raws.get(*index as usize) {
                    let mut sub = Cur {
                        chunk,
                        pos: raw.at,
                        end: raw.at + raw.len,
                    };
                    write_sequence(
                        &mut sub,
                        depth + 1,
                        true,
                        cache,
                        out,
                        &mut ckeys,
                        &mut cfirst,
                    )?;
                }
            }
        }
    }
    let plain: Vec<&Leaf> = node
        .texts
        .iter()
        .filter(|leaf| leaf_visible(leaf, raws) && !leaf_is_xml(leaf, raws))
        .collect();
    if !plain.is_empty() {
        emit_key(out, &mut ckeys, &mut cfirst, "#text");
        if plain.len() == 1 {
            write_leaf(out, plain[0], raws, chunk, cache, depth)?;
        } else {
            out.push('[');
            for (i, leaf) in plain.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_leaf(out, leaf, raws, chunk, cache, depth)?;
            }
            out.push(']');
        }
    }
    out.push('}');
    Ok(())
}

fn write_leaf(
    out: &mut String,
    leaf: &Leaf,
    raws: &[RawVal],
    chunk: &[u8],
    cache: &mut Cache,
    depth: u8,
) -> Result<(), Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Limit);
    }
    match leaf {
        Leaf::Scalar(Scalar::Null) => out.push_str("null"),
        Leaf::Scalar(Scalar::Str(s)) => push_json_str(out, s),
        Leaf::Scalar(Scalar::I64(n)) => {
            let _ = std::fmt::Write::write_fmt(out, format_args!("{n}"));
        }
        Leaf::Scalar(Scalar::U64(n)) => {
            let _ = std::fmt::Write::write_fmt(out, format_args!("{n}"));
        }
        Leaf::Scalar(Scalar::Bool(b)) => out.push_str(if *b { "true" } else { "false" }),
        Leaf::Scalar(Scalar::F64(n)) => {
            if n.is_finite() {
                let _ = std::fmt::Write::write_fmt(out, format_args!("{n}"));
            } else {
                out.push_str("null");
            }
        }
        Leaf::Scalar(Scalar::List(items)) => {
            out.push('[');
            let next = depth.saturating_add(1);
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_leaf(out, &Leaf::Scalar(item.clone()), raws, chunk, cache, next)?;
            }
            out.push(']');
        }
        Leaf::Slot { index, optional: _ } => {
            let Some(raw) = raws.get(*index as usize) else {
                out.push_str("null");
                return Ok(());
            };
            if raw.kind == 0x21 || raw.kind == 0x23 {
                out.push('{');
                let mut keys = Vec::new();
                let mut first = true;
                let mut sub = Cur {
                    chunk,
                    pos: raw.at,
                    end: raw.at + raw.len,
                };
                write_sequence(&mut sub, depth + 1, true, cache, out, &mut keys, &mut first)?;
                out.push('}');
            } else {
                write_raw(out, chunk, raw, cache.timestamp_micros)?;
            }
        }
    }
    Ok(())
}

fn write_raw(out: &mut String, chunk: &[u8], raw: &RawVal, micros: bool) -> Result<(), Error> {
    let bytes = chunk.get(raw.at..raw.at + raw.len).unwrap_or(&[]);
    let kind = raw.kind;
    if kind & 0x80 != 0 {
        write_raw_array(out, kind, bytes, micros)?;
        return Ok(());
    }
    match kind {
        0x00 => out.push_str("null"),
        0x01 => push_json_utf16(out, bytes),
        0x02 => push_json_str(out, &ansi(bytes)),
        0x03 => push_i64(out, bytes.first().copied().unwrap_or(0) as i8 as i64),
        0x04 => push_u64(out, bytes.first().copied().unwrap_or(0) as u64),
        0x05 => push_i64(out, i16_at(bytes) as i64),
        0x06 => push_u64(out, u16_at(bytes) as u64),
        0x07 => push_i64(out, i32_at(bytes) as i64),
        0x08 | 0x10 => push_u64(out, u32_at(bytes) as u64),
        0x09 => push_i64(out, i64_at(bytes)),
        0x0a => push_u64(out, u64_at(bytes)),
        0x0b => {
            if bytes.len() >= 4 {
                let n = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as f64;
                if n.is_finite() {
                    let _ = std::fmt::Write::write_fmt(out, format_args!("{n}"));
                } else {
                    out.push_str("null");
                }
            } else {
                out.push_str("null");
            }
        }
        0x0c => {
            if bytes.len() >= 8 {
                let n = f64::from_le_bytes(bytes[..8].try_into().unwrap());
                if n.is_finite() {
                    let _ = std::fmt::Write::write_fmt(out, format_args!("{n}"));
                } else {
                    out.push_str("null");
                }
            } else {
                out.push_str("null");
            }
        }
        0x0d => out.push_str(if i32_at(bytes) != 0 { "true" } else { "false" }),
        0x0e | 0x20 => push_json_str(out, &hex_bytes(bytes)),
        0x0f => {
            if bytes.len() >= 16 {
                push_json_str(out, &guid_string(bytes));
            } else {
                out.push_str("null");
            }
        }
        0x11 => {
            if bytes.len() >= 8 {
                push_json_str(out, &filetime_value(u64_at(bytes), micros));
            } else {
                out.push_str("null");
            }
        }
        0x12 => push_json_str(out, &systemtime_value(bytes, micros).unwrap_or_default()),
        0x13 => push_json_str(out, &sid_string(bytes).0),
        0x14 => {
            let _ = std::fmt::Write::write_fmt(out, format_args!("\"0x{:x}\"", u32_at(bytes)));
        }
        0x15 => {
            let _ = std::fmt::Write::write_fmt(out, format_args!("\"0x{:x}\"", u64_at(bytes)));
        }
        _ => push_json_str(out, &hex_bytes(bytes)),
    }
    Ok(())
}

fn write_raw_array(out: &mut String, kind: u8, bytes: &[u8], micros: bool) -> Result<(), Error> {
    let elem = kind & 0x7f;
    if elem == 0x01 {
        let parts = utf16_list(bytes);
        out.push('[');
        for (i, part) in parts.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(out, part);
        }
        out.push(']');
        return Ok(());
    }
    let width = match elem {
        0x03 | 0x04 => 1,
        0x05 | 0x06 => 2,
        0x07 | 0x08 | 0x0b | 0x0d | 0x14 => 4,
        0x09 | 0x0a | 0x0c | 0x11 | 0x15 => 8,
        0x0f | 0x12 => 16,
        _ => {
            push_json_str(out, &hex_bytes(bytes));
            return Ok(());
        }
    };
    out.push('[');
    let mut i = 0;
    let mut first = true;
    while i + width <= bytes.len() {
        if !first {
            out.push(',');
        }
        first = false;
        let slice = &bytes[i..i + width];
        let raw = RawVal {
            kind: elem,
            at: 0,
            len: width,
        };
        // write_raw indexes into chunk; pass the slice as a fake chunk by writing directly.
        write_raw_slice(out, elem, slice, micros)?;
        let _ = raw;
        i += width;
    }
    out.push(']');
    Ok(())
}

fn write_raw_slice(out: &mut String, kind: u8, bytes: &[u8], micros: bool) -> Result<(), Error> {
    write_raw(
        out,
        bytes,
        &RawVal {
            kind,
            at: 0,
            len: bytes.len(),
        },
        micros,
    )
}

fn push_leaf_unquoted(
    out: &mut String,
    leaf: &Leaf,
    raws: &[RawVal],
    chunk: &[u8],
) -> Result<(), Error> {
    match leaf {
        Leaf::Scalar(Scalar::Str(s)) => escape_into(out, s),
        Leaf::Slot { index, .. } => {
            if let Some(raw) = raws.get(*index as usize) {
                let bytes = chunk.get(raw.at..raw.at + raw.len).unwrap_or(&[]);
                if raw.kind == 0x01 {
                    escape_utf16(out, bytes);
                } else if raw.kind == 0x02 {
                    escape_into(out, &ansi(bytes));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn leaf_is_string(leaf: &Leaf, raws: &[RawVal]) -> bool {
    match leaf {
        Leaf::Scalar(Scalar::Str(_)) => true,
        Leaf::Slot { index, .. } => raws
            .get(*index as usize)
            .map(|r| r.kind == 0x01 || r.kind == 0x02)
            .unwrap_or(false),
        _ => false,
    }
}

fn leaf_is_xml(leaf: &Leaf, raws: &[RawVal]) -> bool {
    match leaf {
        Leaf::Slot { index, .. } => raws
            .get(*index as usize)
            .map(|r| r.kind == 0x21 || r.kind == 0x23)
            .unwrap_or(false),
        _ => false,
    }
}

fn leaf_visible(leaf: &Leaf, raws: &[RawVal]) -> bool {
    match leaf {
        Leaf::Scalar(Scalar::Null) => false,
        Leaf::Scalar(_) => true,
        Leaf::Slot { index, optional } => match raws.get(*index as usize) {
            Some(raw) if raw.kind == 0 && *optional => false,
            None => !*optional,
            Some(_) => true,
        },
    }
}

fn node_visible(node: &Node, raws: &[RawVal]) -> bool {
    attrs_visible(node, raws) || body_visible(node, raws)
}

fn attrs_visible(node: &Node, raws: &[RawVal]) -> bool {
    node.attrs
        .iter()
        .any(|(name, leaf)| !(node.name == "Data" && name == "Name") && leaf_visible(leaf, raws))
}

fn body_visible(node: &Node, raws: &[RawVal]) -> bool {
    node.texts.iter().any(|leaf| leaf_visible(leaf, raws))
        || node.children.iter().any(|child| node_visible(child, raws))
}

fn attr_string(node: &Node, want: &str, raws: &[RawVal], chunk: &[u8]) -> Option<String> {
    let (_, leaf) = node.attrs.iter().find(|(name, _)| name == want)?;
    match leaf {
        Leaf::Scalar(Scalar::Str(s)) => Some(s.clone()),
        Leaf::Slot { index, .. } => {
            let raw = raws.get(*index as usize)?;
            let bytes = chunk.get(raw.at..raw.at + raw.len)?;
            if raw.kind == 0x01 {
                Some(utf16(bytes))
            } else if raw.kind == 0x02 {
                Some(ansi(bytes))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn emit_key(out: &mut String, keys: &mut Vec<String>, first: &mut bool, name: &str) {
    let mut key = name.to_string();
    if keys.iter().any(|k| k == &key) {
        let mut n = 1;
        loop {
            let alt = format!("{name}_{n}");
            if !keys.iter().any(|k| k == &alt) {
                key = alt;
                break;
            }
            n += 1;
            if n > 10_000 {
                break;
            }
        }
    }
    if !*first {
        out.push(',');
    }
    *first = false;
    push_json_str(out, &key);
    out.push(':');
    keys.push(key);
}

fn push_json_str(out: &mut String, text: &str) {
    out.push('"');
    escape_into(out, text);
    out.push('"');
}

fn push_escaped_char(out: &mut String, ch: char) {
    match ch {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        // Escape C0 controls plus Unicode line/next-line separators (U+0085,
        // U+2028, U+2029) so JSONL splitlines() / JS readers never break lines.
        c if (c as u32) < 0x20 || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}') => {
            let _ = std::fmt::Write::write_fmt(out, format_args!("\\u{:04x}", c as u32));
        }
        c => out.push(c),
    }
}

fn escape_into(out: &mut String, text: &str) {
    for ch in text.chars() {
        push_escaped_char(out, ch);
    }
}

fn push_json_utf16(out: &mut String, bytes: &[u8]) {
    out.push('"');
    escape_utf16(out, bytes);
    out.push('"');
}

fn escape_utf16(out: &mut String, bytes: &[u8]) {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        units.push(u16::from_le_bytes([pair[0], pair[1]]));
    }
    if units.last() == Some(&0) {
        units.pop();
    }
    for ch in char::decode_utf16(units) {
        push_escaped_char(out, ch.unwrap_or('\u{FFFD}'));
    }
}

fn push_i64(out: &mut String, n: i64) {
    let _ = std::fmt::Write::write_fmt(out, format_args!("{n}"));
}
fn push_u64(out: &mut String, n: u64) {
    let _ = std::fmt::Write::write_fmt(out, format_args!("{n}"));
}
fn i16_at(b: &[u8]) -> i16 {
    if b.len() < 2 {
        0
    } else {
        i16::from_le_bytes([b[0], b[1]])
    }
}
fn u16_at(b: &[u8]) -> u16 {
    if b.len() < 2 {
        0
    } else {
        u16::from_le_bytes([b[0], b[1]])
    }
}
fn i32_at(b: &[u8]) -> i32 {
    if b.len() < 4 {
        0
    } else {
        i32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }
}
fn u32_at(b: &[u8]) -> u32 {
    if b.len() < 4 {
        0
    } else {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }
}
fn i64_at(b: &[u8]) -> i64 {
    if b.len() < 8 {
        0
    } else {
        i64::from_le_bytes(b[..8].try_into().unwrap())
    }
}
fn u64_at(b: &[u8]) -> u64 {
    if b.len() < 8 {
        0
    } else {
        u64::from_le_bytes(b[..8].try_into().unwrap())
    }
}

fn parse_sequence(
    cur: &mut Cur<'_>,
    depth: u8,
    in_sub: bool,
    cache: &mut Cache,
) -> Result<Vec<Node>, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Limit);
    }
    let mut nodes = Vec::new();
    while cur.pos < cur.end {
        let token = cur.u8()?;
        match token {
            0x00 => break,
            0x0f => {
                // Fragment header: major, minor, flags.
                let _ = cur.u8()?;
                let _ = cur.u8()?;
                let _ = cur.u8()?;
            }
            0x0c => {
                nodes.extend(template_instance(cur, depth.saturating_add(1), cache)?);
            }
            0x01 | 0x41 => {
                if let Some(node) = element(cur, token, depth, in_sub, cache)? {
                    nodes.push(node);
                }
            }
            0x04 => {
                // End tag with no open element: stop this sequence.
                break;
            }
            _ => return Err(Error::BadToken(token, cur.pos)),
        }
    }
    Ok(nodes)
}

fn element(
    cur: &mut Cur<'_>,
    token: u8,
    depth: u8,
    in_sub: bool,
    cache: &mut Cache,
) -> Result<Option<Node>, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Limit);
    }
    let has_attrs = token == 0x41;
    // The dependency id is not present when this start tag sits inside a
    // binary-XML substitution. A size that cannot fit in a chunk means those
    // two bytes were not a dependency id.
    let mut saw_dep = !in_sub;
    if saw_dep {
        let _dep = cur.u16()?;
    }
    let mut data_size = cur.u32()?;
    if saw_dep && data_size as usize > cur.chunk.len() && cur.pos >= 6 {
        cur.pos -= 6;
        data_size = cur.u32()?;
        saw_dep = false;
        let _ = saw_dep;
    }
    let _ = data_size;
    let name = name_ref(cur, cache)?;
    let mut attrs = Vec::new();
    if has_attrs {
        let list_len = cur.u32()? as usize;
        if list_len > cur.remaining() {
            return Err(Error::Truncated(cur.pos));
        }
        let list_end = cur.pos + list_len;
        let saved = cur.end;
        cur.end = list_end;
        while cur.pos < list_end {
            let t = cur.u8()?;
            if t != 0x06 && t != 0x46 {
                return Err(Error::BadToken(t, cur.pos));
            }
            let attr_name = name_ref(cur, cache)?;
            let value = attr_value(cur, cache)?;
            attrs.push((attr_name, value));
            if t == 0x06 {
                break;
            }
        }
        cur.pos = list_end;
        cur.end = saved;
    }
    if cur.pos >= cur.end {
        return Ok(Some(Node {
            name,
            attrs,
            texts: Vec::new(),
            children: Vec::new(),
        }));
    }
    let closer = cur.u8()?;
    let (texts, children) = match closer {
        0x03 => (Vec::new(), Vec::new()),
        0x02 => content(cur, depth, in_sub, cache)?,
        _ => return Err(Error::BadToken(closer, cur.pos)),
    };
    let node = Node {
        name,
        attrs,
        texts,
        children,
    };
    if node.attrs.is_empty() && node.texts.is_empty() && node.children.is_empty() {
        return Ok(None);
    }
    Ok(Some(node))
}

fn content(
    cur: &mut Cur<'_>,
    depth: u8,
    in_sub: bool,
    cache: &mut Cache,
) -> Result<(Vec<Leaf>, Vec<Node>), Error> {
    let mut texts = Vec::new();
    let mut children = Vec::new();
    while cur.pos < cur.end {
        let token = cur.u8()?;
        match token {
            0x04 | 0x00 => break,
            0x01 | 0x41 => {
                if let Some(node) = element(cur, token, depth + 1, in_sub, cache)? {
                    children.push(node);
                }
            }
            0x0c => children.extend(template_instance(cur, depth + 1, cache)?),
            0x0f => {
                let _ = cur.u8()?;
                let _ = cur.u8()?;
                let _ = cur.u8()?;
            }
            0x05 | 0x45 => texts.push(inline_value(cur, cache.timestamp_micros)?),
            0x0d | 0x0e => texts.push(slot(cur, token == 0x0e)?),
            0x08 | 0x48 => texts.push(Leaf::Scalar(Scalar::Str(char_ref(cur)?))),
            0x09 | 0x49 => texts.push(Leaf::Scalar(Scalar::Str(entity(cur, cache)?))),
            0x07 | 0x47 => texts.push(Leaf::Scalar(inline_string(cur)?)),
            0x0a => {
                let _ = name_ref(cur, cache)?;
            }
            0x0b => {
                let _ = inline_string(cur)?;
            }
            _ => return Err(Error::BadToken(token, cur.pos)),
        }
    }
    Ok((texts, children))
}

fn slot(cur: &mut Cur<'_>, optional: bool) -> Result<Leaf, Error> {
    let index = cur.u16()?;
    let _kind = cur.u8()?;
    Ok(Leaf::Slot { index, optional })
}

fn attr_value(cur: &mut Cur<'_>, cache: &mut Cache) -> Result<Leaf, Error> {
    let mut parts: Vec<Leaf> = Vec::new();
    loop {
        if cur.pos >= cur.end {
            break;
        }
        let token = cur.u8()?;
        let more = matches!(token, 0x45 | 0x48 | 0x49);
        match token {
            0x05 | 0x45 => parts.push(inline_value(cur, cache.timestamp_micros)?),
            0x0d | 0x0e => parts.push(slot(cur, token == 0x0e)?),
            0x08 | 0x48 => parts.push(Leaf::Scalar(Scalar::Str(char_ref(cur)?))),
            0x09 | 0x49 => parts.push(Leaf::Scalar(Scalar::Str(entity(cur, cache)?))),
            other => {
                cur.pos -= 1;
                if parts.is_empty() {
                    return Err(Error::BadToken(other, cur.pos));
                }
                break;
            }
        }
        if !more {
            break;
        }
    }
    Ok(coalesce(parts))
}

fn coalesce(parts: Vec<Leaf>) -> Leaf {
    if parts.len() == 1 {
        return parts.into_iter().next().unwrap();
    }
    let mut text = String::new();
    for part in parts {
        if let Leaf::Scalar(Scalar::Str(s)) = part {
            text.push_str(&s);
        }
    }
    Leaf::Scalar(Scalar::Str(text))
}

fn inline_value(cur: &mut Cur<'_>, micros: bool) -> Result<Leaf, Error> {
    let kind = cur.u8()?;
    let scalar = match kind {
        0x00 => Scalar::Null,
        0x01 => inline_string(cur)?,
        0x02 => {
            let n = cur.u16()? as usize;
            let raw = cur.bytes(n)?.to_vec();
            Scalar::Str(ansi(&raw))
        }
        0x03 => Scalar::I64(cur.u8()? as i8 as i64),
        0x04 => Scalar::U64(cur.u8()? as u64),
        0x05 => Scalar::I64(i16::from_le_bytes(cur.bytes(2)?.try_into().unwrap()) as i64),
        0x06 => Scalar::U64(u16::from_le_bytes(cur.bytes(2)?.try_into().unwrap()) as u64),
        0x07 => Scalar::I64(i32::from_le_bytes(cur.bytes(4)?.try_into().unwrap()) as i64),
        0x08 => Scalar::U64(u32::from_le_bytes(cur.bytes(4)?.try_into().unwrap()) as u64),
        0x09 => Scalar::I64(i64::from_le_bytes(cur.bytes(8)?.try_into().unwrap())),
        0x0a => Scalar::U64(u64::from_le_bytes(cur.bytes(8)?.try_into().unwrap())),
        0x0b => Scalar::F64(f32::from_le_bytes(cur.bytes(4)?.try_into().unwrap()) as f64),
        0x0c => Scalar::F64(f64::from_le_bytes(cur.bytes(8)?.try_into().unwrap())),
        0x0d => Scalar::Bool(i32::from_le_bytes(cur.bytes(4)?.try_into().unwrap()) != 0),
        0x0f => Scalar::Str(guid_string(cur.bytes(16)?)),
        0x11 => Scalar::Str(filetime_value(
            u64::from_le_bytes(cur.bytes(8)?.try_into().unwrap()),
            micros,
        )),
        0x12 => {
            let raw = cur.bytes(16)?;
            Scalar::Str(systemtime_value(raw, micros).unwrap_or_default())
        }
        0x13 => {
            // SID length is inside the structure; bound it by what remains.
            let avail = cur.remaining().min(256);
            let snapshot = &cur.chunk[cur.pos..cur.pos + avail];
            let (text, used) = sid_string(snapshot);
            let _ = cur.bytes(used)?;
            Scalar::Str(text)
        }
        0x14 => Scalar::Str(format!(
            "0x{:x}",
            u32::from_le_bytes(cur.bytes(4)?.try_into().unwrap())
        )),
        0x15 => Scalar::Str(format!(
            "0x{:x}",
            u64::from_le_bytes(cur.bytes(8)?.try_into().unwrap())
        )),
        _ => return Err(Error::BadToken(kind, cur.pos)),
    };
    Ok(Leaf::Scalar(scalar))
}

fn inline_string(cur: &mut Cur<'_>) -> Result<Scalar, Error> {
    let n = cur.u16()? as usize;
    if n > MAX_CHARS {
        return Err(Error::Limit);
    }
    let raw = cur.bytes(n * 2)?;
    Ok(Scalar::Str(utf16(raw)))
}

fn char_ref(cur: &mut Cur<'_>) -> Result<String, Error> {
    let unit = cur.u16()?;
    Ok(char::from_u32(unit as u32)
        .map(|c| c.to_string())
        .unwrap_or_else(|| format!("&#{unit};")))
}

fn entity(cur: &mut Cur<'_>, cache: &mut Cache) -> Result<String, Error> {
    let name = name_ref(cur, cache)?;
    Ok(match name.as_str() {
        "lt" => "<".into(),
        "gt" => ">".into(),
        "amp" => "&".into(),
        "quot" => "\"".into(),
        "apos" => "'".into(),
        other => other.to_string(),
    })
}

fn template_instance(cur: &mut Cur<'_>, depth: u8, cache: &mut Cache) -> Result<Vec<Node>, Error> {
    let _marker = cur.u8()?;
    let _local_id = cur.u32()?;
    let def_at = cur.u32()? as usize;
    let shape = load_shape(cur, def_at, depth, cache)?;
    let count = cur.u32()? as usize;
    if count > MAX_VALUES {
        return Err(Error::Limit);
    }
    let mut desc = Vec::with_capacity(count);
    for _ in 0..count {
        let size = cur.u16()? as usize;
        let kind = cur.u8()?;
        let _pad = cur.u8()?;
        desc.push((size, kind));
    }
    let mut values = Vec::with_capacity(count);
    for (size, kind) in desc {
        values.push(hold(cur, kind, size, cache.timestamp_micros)?);
    }
    let mut resolved = Vec::new();
    for node in shape.iter() {
        if let Some(node) = resolve(
            node.clone(),
            &values,
            cur.chunk,
            depth,
            cache.timestamp_micros,
        )? {
            resolved.push(node);
        }
    }
    Ok(resolved)
}

fn load_shape(
    cur: &mut Cur<'_>,
    def_at: usize,
    depth: u8,
    cache: &mut Cache,
) -> Result<Arc<Vec<Node>>, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Limit);
    }
    if let Some(cached) = cache.templates.get(&def_at) {
        return Ok(Arc::clone(cached));
    }
    // Re-entrancy means a cyclic template graph — refuse instead of recursing forever.
    if !cache.building.insert(def_at) {
        return Err(Error::Limit);
    }
    let built = if def_at == cur.pos {
        definition_body(cur, depth, cache)
    } else {
        let mut at = Cur {
            chunk: cur.chunk,
            pos: def_at,
            end: cur.chunk.len(),
        };
        definition_body(&mut at, depth, cache)
    };
    cache.building.remove(&def_at);
    let built = Arc::new(built?);
    cache.templates.insert(def_at, Arc::clone(&built));
    Ok(built)
}

fn definition_body(cur: &mut Cur<'_>, depth: u8, cache: &mut Cache) -> Result<Vec<Node>, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Limit);
    }
    let _next = cur.u32()?;
    let _guid = cur.bytes(16)?;
    let size = cur.u32()? as usize;
    if size > cur.remaining() {
        return Err(Error::Truncated(cur.pos));
    }
    let frag_end = cur.pos + size;
    let saved = cur.end;
    cur.end = frag_end;
    let nodes = parse_sequence(cur, depth, false, cache)?;
    cur.pos = frag_end;
    cur.end = saved;
    Ok(nodes)
}

fn hold(cur: &mut Cur<'_>, kind: u8, size: usize, micros: bool) -> Result<Held, Error> {
    if size > cur.remaining() {
        return Err(Error::Truncated(cur.pos));
    }
    let at = cur.pos;
    let raw = cur.bytes(size)?;
    if kind == 0x21 || kind == 0x23 {
        return Ok(Held::Xml { at, len: size });
    }
    if kind & 0x80 != 0 {
        return Ok(Held::Ready(decode_array(kind, raw, micros)?));
    }
    Ok(Held::Ready(decode_fixed(kind, raw, micros)?))
}

fn decode_fixed(kind: u8, raw: &[u8], micros: bool) -> Result<Scalar, Error> {
    match kind {
        0x00 => Ok(Scalar::Null),
        0x01 => Ok(Scalar::Str(utf16(raw))),
        0x02 => Ok(Scalar::Str(ansi(raw))),
        0x03 => need(raw, 1).map(|b| Scalar::I64(b[0] as i8 as i64)),
        0x04 => need(raw, 1).map(|b| Scalar::U64(b[0] as u64)),
        0x05 => need(raw, 2).map(|b| Scalar::I64(i16::from_le_bytes([b[0], b[1]]) as i64)),
        0x06 => need(raw, 2).map(|b| Scalar::U64(u16::from_le_bytes([b[0], b[1]]) as u64)),
        0x07 => need(raw, 4).map(|b| Scalar::I64(i32_le(b) as i64)),
        0x08 | 0x10 => need(raw, 4).map(|b| Scalar::U64(u32_le(b) as u64)),
        0x09 => need(raw, 8).map(|b| Scalar::I64(i64_le(b))),
        0x0a => need(raw, 8).map(|b| Scalar::U64(u64_le(b))),
        0x0b => {
            need(raw, 4).map(|b| Scalar::F64(f32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f64))
        }
        0x0c => need(raw, 8).map(|b| Scalar::F64(f64::from_le_bytes(b[..8].try_into().unwrap()))),
        0x0d => need(raw, 4).map(|b| Scalar::Bool(i32_le(b) != 0)),
        0x0e => Ok(Scalar::Str(hex_bytes(raw))),
        0x0f => need(raw, 16).map(guid_string).map(Scalar::Str),
        0x11 => need(raw, 8).map(|b| Scalar::Str(filetime_value(u64_le(b), micros))),
        0x12 => Ok(Scalar::Str(
            systemtime_value(raw, micros).unwrap_or_default(),
        )),
        0x13 => Ok(Scalar::Str(sid_string(raw).0)),
        0x14 => need(raw, 4).map(|b| Scalar::Str(format!("0x{:x}", u32_le(b)))),
        0x15 => need(raw, 8).map(|b| Scalar::Str(format!("0x{:x}", u64_le(b)))),
        0x20 => Ok(Scalar::Str(hex_bytes(raw))),
        _ => Ok(Scalar::Str(hex_bytes(raw))),
    }
}

fn decode_array(kind: u8, raw: &[u8], micros: bool) -> Result<Scalar, Error> {
    let elem = kind & 0x7f;
    if elem == 0x01 {
        // Spec: array strings are separated by a UTF-16 NUL. An empty slot
        // between separators is a real empty string; only a trailing separator
        // is the closer for the last value.
        return Ok(Scalar::List(
            utf16_list(raw).into_iter().map(Scalar::Str).collect(),
        ));
    }
    let width = match elem {
        0x03 | 0x04 => 1,
        0x05 | 0x06 => 2,
        0x07 | 0x08 | 0x0b | 0x0d | 0x14 => 4,
        0x09 | 0x0a | 0x0c | 0x11 | 0x15 => 8,
        0x0f | 0x12 => 16,
        _ => return Ok(Scalar::Str(hex_bytes(raw))),
    };
    let mut items = Vec::new();
    for chunk in raw.chunks(width) {
        if chunk.len() < width {
            break;
        }
        items.push(decode_fixed(elem, chunk, micros)?);
    }
    Ok(Scalar::List(items))
}

fn resolve(
    node: Node,
    values: &[Held],
    chunk: &[u8],
    depth: u8,
    micros: bool,
) -> Result<Option<Node>, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Limit);
    }
    let mut attrs = Vec::new();
    for (key, leaf) in node.attrs {
        match resolve_leaf(leaf, values, chunk, depth, micros)? {
            Resolved::Text(scalar) => attrs.push((key, Leaf::Scalar(scalar))),
            Resolved::Nodes(_) | Resolved::Drop => {}
        }
    }
    let mut texts = Vec::new();
    let mut children = node.children;
    for leaf in node.texts {
        match resolve_leaf(leaf, values, chunk, depth, micros)? {
            Resolved::Text(scalar) => texts.push(Leaf::Scalar(scalar)),
            Resolved::Nodes(extra) => children.extend(extra),
            Resolved::Drop => {}
        }
    }
    let mut kept = Vec::new();
    let next = depth.saturating_add(1);
    for child in children {
        if let Some(child) = resolve(child, values, chunk, next, micros)? {
            kept.push(child);
        }
    }
    if attrs.is_empty() && texts.is_empty() && kept.is_empty() {
        return Ok(None);
    }
    Ok(Some(Node {
        name: node.name,
        attrs,
        texts,
        children: kept,
    }))
}

fn resolve_leaf(
    leaf: Leaf,
    values: &[Held],
    chunk: &[u8],
    depth: u8,
    micros: bool,
) -> Result<Resolved, Error> {
    match leaf {
        Leaf::Scalar(s) => Ok(Resolved::Text(s)),
        Leaf::Slot { index, optional } => {
            let Some(held) = values.get(index as usize) else {
                return Ok(if optional {
                    Resolved::Drop
                } else {
                    Resolved::Text(Scalar::Null)
                });
            };
            match held {
                Held::Ready(Scalar::Null) if optional => Ok(Resolved::Drop),
                Held::Ready(other) => Ok(Resolved::Text(other.clone())),
                Held::Xml { at, len } => {
                    if *at + *len > chunk.len() {
                        return Ok(Resolved::Drop);
                    }
                    let mut cur = Cur {
                        chunk,
                        pos: *at,
                        end: *at + *len,
                    };
                    let mut nested = Cache::new(micros);
                    let nodes = match cur.chunk.get(*at).copied() {
                        Some(0x0f) | Some(0x0c) | Some(0x01) | Some(0x41) => {
                            parse_sequence(&mut cur, depth + 1, true, &mut nested)?
                        }
                        _ => {
                            return Ok(Resolved::Text(Scalar::Str(utf16(&chunk[*at..*at + *len]))))
                        }
                    };
                    // Fill substitutions that appear inside the nested fragment
                    // using the same value vector (they refer to this instance).
                    let mut filled = Vec::new();
                    for node in nodes {
                        if let Some(node) = resolve(node, values, chunk, depth + 1, micros)? {
                            filled.push(node);
                        }
                    }
                    Ok(Resolved::Nodes(filled))
                }
            }
        }
    }
}

fn name_ref(cur: &mut Cur<'_>, cache: &mut Cache) -> Result<String, Error> {
    let off = cur.u32()? as usize;
    if off == cur.pos {
        skip_resident_name(cur, off)?;
    }
    if let Some(cached) = cache.names.get(&off) {
        return Ok(cached.clone());
    }
    let name = load_name(cur.chunk, off)?;
    cache.names.insert(off, name.clone());
    Ok(name)
}

fn skip_resident_name(cur: &mut Cur<'_>, off: usize) -> Result<(), Error> {
    if off + 8 > cur.chunk.len() {
        return Err(Error::BadName(off));
    }
    let n = u16::from_le_bytes([cur.chunk[off + 6], cur.chunk[off + 7]]) as usize;
    if n > MAX_CHARS {
        return Err(Error::Limit);
    }
    // 4 unknown + 2 hash + 2 count + UTF-16 + trailing NUL word.
    let total = 8 + n * 2 + 2;
    if cur.pos + total > cur.chunk.len() {
        return Err(Error::BadName(off));
    }
    cur.pos += total;
    Ok(())
}

fn load_name(chunk: &[u8], off: usize) -> Result<String, Error> {
    if off + 8 > chunk.len() {
        return Err(Error::BadName(off));
    }
    let n = u16::from_le_bytes([chunk[off + 6], chunk[off + 7]]) as usize;
    if n > MAX_CHARS {
        return Err(Error::Limit);
    }
    let start = off + 8;
    let end = start + n * 2;
    if end > chunk.len() {
        return Err(Error::BadName(off));
    }
    Ok(utf16(&chunk[start..end]))
}

fn insert_node(map: &mut Map<String, Value>, node: &Node) {
    if node.name == "Data" {
        if let Some(key) = attr_text(node, "Name") {
            push_key(map, &key, body_value(node).unwrap_or(Value::Null));
            return;
        }
    }
    let attrs = attr_object(node);
    let body = body_value(node);
    let attrs_empty = attrs.is_empty();
    if !attrs_empty {
        push_key(
            map,
            &format!("{}_attributes", node.name),
            Value::Object(attrs),
        );
    }
    if let Some(body) = body {
        push_key(map, &node.name, body);
    } else if attrs_empty {
        push_key(map, &node.name, Value::Null);
    }
}

fn attr_text(node: &Node, want: &str) -> Option<String> {
    node.attrs
        .iter()
        .find_map(|(k, v)| if k == want { scalar_string(v) } else { None })
}

fn attr_object(node: &Node) -> Map<String, Value> {
    let mut map = Map::new();
    for (k, v) in &node.attrs {
        if node.name == "Data" && k == "Name" {
            continue;
        }
        if let Leaf::Scalar(s) = v {
            map.insert(k.clone(), scalar_json(s));
        }
    }
    map
}

fn body_value(node: &Node) -> Option<Value> {
    let mut text_parts: Vec<Value> = Vec::new();
    for leaf in &node.texts {
        if let Leaf::Scalar(s) = leaf {
            if !matches!(s, Scalar::Null) {
                text_parts.push(scalar_json(s));
            }
        }
    }
    if node.children.is_empty() {
        return match text_parts.len() {
            0 => None,
            1 => text_parts.pop(),
            _ => {
                if text_parts.iter().all(|v| v.is_string()) {
                    let mut joined = String::new();
                    for part in text_parts {
                        if let Value::String(s) = part {
                            joined.push_str(&s);
                        }
                    }
                    Some(Value::String(joined))
                } else {
                    Some(Value::Array(text_parts))
                }
            }
        };
    }
    let mut map = Map::new();
    for child in &node.children {
        insert_node(&mut map, child);
    }
    if text_parts.len() == 1 {
        map.insert("#text".into(), text_parts.pop().unwrap());
    } else if text_parts.len() > 1 {
        map.insert("#text".into(), Value::Array(text_parts));
    }
    Some(Value::Object(map))
}

fn push_key(map: &mut Map<String, Value>, key: &str, value: Value) {
    if !map.contains_key(key) {
        map.insert(key.to_string(), value);
        return;
    }
    for n in 1..10_000 {
        let alt = format!("{key}_{n}");
        if !map.contains_key(&alt) {
            map.insert(alt, value);
            return;
        }
    }
}

fn scalar_string(leaf: &Leaf) -> Option<String> {
    let Leaf::Scalar(s) = leaf else {
        return None;
    };
    Some(match s {
        Scalar::Str(s) => s.clone(),
        Scalar::I64(n) => n.to_string(),
        Scalar::U64(n) => n.to_string(),
        Scalar::Bool(b) => b.to_string(),
        Scalar::Null => String::new(),
        Scalar::F64(n) => n.to_string(),
        Scalar::List(_) => String::new(),
    })
}

fn scalar_json(s: &Scalar) -> Value {
    match s {
        Scalar::Null => Value::Null,
        Scalar::Str(s) => Value::String(s.clone()),
        Scalar::I64(n) => Value::Number((*n).into()),
        Scalar::U64(n) => Number::from(*n).into(),
        Scalar::Bool(b) => Value::Bool(*b),
        Scalar::F64(n) => Number::from_f64(*n)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        Scalar::List(items) => Value::Array(items.iter().map(scalar_json).collect()),
    }
}

fn utf16_list(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes
        .chunks(2)
        .filter(|c| c.len() == 2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let mut parts = Vec::new();
    let mut current = Vec::new();
    for unit in units {
        if unit == 0 {
            parts.push(String::from_utf16_lossy(&current));
            current.clear();
        } else {
            current.push(unit);
        }
    }
    if !current.is_empty() {
        parts.push(String::from_utf16_lossy(&current));
    }
    parts
}

fn utf16(bytes: &[u8]) -> String {
    let mut units: Vec<u16> = bytes
        .chunks(2)
        .filter(|c| c.len() == 2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    if units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16_lossy(&units)
}

fn ansi(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    WINDOWS_1252.decode(&bytes[..end]).0.into_owned()
}

fn guid_string(bytes: &[u8]) -> String {
    let d1 = u32_le(bytes);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

fn need(raw: &[u8], n: usize) -> Result<&[u8], Error> {
    if raw.len() < n {
        Err(Error::Truncated(0))
    } else {
        Ok(raw)
    }
}
fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
fn u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}
fn i32_le(b: &[u8]) -> i32 {
    i32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
fn i64_le(b: &[u8]) -> i64 {
    i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_record_returns_error_not_empty_object() {
        let mut cache = Cache::new(true);
        let mut out = String::new();
        let err = write_record_json(&[0x00], 0, 1, &mut cache, &mut out);
        assert!(matches!(err, Err(Error::Empty)));
    }

    #[test]
    fn escapes_unicode_line_separators_in_utf8_and_utf16() {
        let mut utf8_out = String::new();
        push_json_str(&mut utf8_out, "a\u{0085}b\u{2028}c\u{2029}d");
        assert_eq!(utf8_out, "\"a\\u0085b\\u2028c\\u2029d\"");
        let parsed: Value = serde_json::from_str(&utf8_out).expect("valid utf8 json");
        assert_eq!(parsed.as_str(), Some("a\u{0085}b\u{2028}c\u{2029}d"));

        let units: Vec<u8> = "a\u{0085}b\u{2028}c\u{2029}d"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let mut utf16_out = String::new();
        push_json_utf16(&mut utf16_out, &units);
        assert_eq!(utf16_out, "\"a\\u0085b\\u2028c\\u2029d\"");
        let parsed16: Value = serde_json::from_str(&utf16_out).expect("valid utf16 json");
        assert_eq!(parsed16.as_str(), Some("a\u{0085}b\u{2028}c\u{2029}d"));
    }

    #[test]
    fn truncated_float_and_missing_slot_emit_null() {
        let mut out = String::new();
        write_raw_slice(&mut out, 0x0b, &[1, 2], true).unwrap();
        assert_eq!(out, "null");

        out.clear();
        write_raw_slice(&mut out, 0x0c, &[1, 2, 3], true).unwrap();
        assert_eq!(out, "null");

        out.clear();
        let mut cache = Cache::new(true);
        write_leaf(
            &mut out,
            &Leaf::Slot {
                index: 5,
                optional: true,
            },
            &[],
            &[],
            &mut cache,
            0,
        )
        .unwrap();
        assert_eq!(out, "null");
    }
}
