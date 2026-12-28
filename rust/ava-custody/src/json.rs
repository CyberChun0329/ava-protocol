//! RFC 8259 JSON parser with deterministic canonical serialization.
//!
//! The parser rejects duplicate keys at any depth, including escaped equivalents,
//! rejects `NaN` and infinities, and caps recursion depth at 128. It preserves
//! arbitrary-precision integers, including 256-bit `policyId` values, and distinguishes
//! them from floats and booleans.
//!
//! Canonical output sorts keys by Unicode scalar value, omits whitespace around separators,
//! and emits non-ASCII characters directly as UTF-8.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::{Deref, DerefMut};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_JSON_DEPTH: usize = 128;

const MAX_U256_DECIMAL: &str =
    "115792089237316195423570985008687907853269984665640564039457584007913129639935";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    InvalidJson(&'static str),
    DuplicateKey(String),
    InvalidConstant,
    DepthExceeded,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JsonError::InvalidJson(msg) => f.write_str(msg),
            JsonError::DuplicateKey(k) => {
                if k.is_empty() {
                    f.write_str("Duplicate JSON field")
                } else {
                    write!(f, "Duplicate JSON field: {k}")
                }
            }
            JsonError::InvalidConstant => f.write_str("Invalid JSON constant"),
            JsonError::DepthExceeded => f.write_str("JSON nesting depth exceeded"),
        }
    }
}

impl std::error::Error for JsonError {}

#[derive(Debug, Clone)]
pub enum JsonValue {
    Null,
    Bool(bool),
    /// Exact base-10 integer with an optional minus sign, no leading zeros, and `0` for zero.
    Int(String),
    /// Finite IEEE-754 f64 value.
    Float(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl PartialEq for JsonValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (JsonValue::Null, JsonValue::Null) => true,
            (JsonValue::Bool(a), JsonValue::Bool(b)) => a == b,
            (JsonValue::Int(a), JsonValue::Int(b)) => a == b,
            (JsonValue::Float(a), JsonValue::Float(b)) => {
                !a.is_nan() && !b.is_nan() && a.to_bits() == b.to_bits()
            }
            (JsonValue::String(a), JsonValue::String(b)) => a == b,
            (JsonValue::Array(a), JsonValue::Array(b)) => a == b,
            (JsonValue::Object(a), JsonValue::Object(b)) => a == b,
            _ => false,
        }
    }
}

macro_rules! json_obj {
    ($($k:expr => $v:expr),* $(,)?) => {{
        let mut map = ::std::collections::BTreeMap::new();
        $(map.insert(::std::string::String::from($k), $v);)*
        $crate::json::JsonValue::Object(map)
    }};
}
pub(crate) use json_obj;

impl JsonValue {
    pub fn int_u64(v: u64) -> Self {
        JsonValue::Int(v.to_string())
    }

    pub fn int_usize(v: usize) -> Self {
        JsonValue::Int(v.to_string())
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(arr) => Some(arr),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Int(s) => s.parse::<u64>().ok(),
            _ => None,
        }
    }

    pub fn is_int_eq(&self, target: &str) -> bool {
        matches!(self, JsonValue::Int(s) if s == target)
    }

    /// Accept only an integer `policyId` in `1..=2^256 - 1`.
    pub fn is_valid_policy_id(&self) -> bool {
        match self {
            JsonValue::Int(s) => is_valid_policy_id_str(s),
            _ => false,
        }
    }

    /// Serialize to compact canonical JSON bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, JsonError> {
        let mut out = Vec::new();
        append_canonical_json(self, &mut out)?;
        Ok(out)
    }

    /// Serialize with `suffix` into a pre-sized zeroizing buffer. The buffer can hold
    /// the output without reallocating and is scrubbed on drop, including on errors.
    pub(crate) fn to_canonical_zeroizing_with_suffix(
        &self,
        suffix: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, JsonError> {
        let cap = add_size(canonical_size_upper_bound(self)?, suffix.len())?;
        let mut out = Zeroizing::new(Vec::with_capacity(cap));
        write_canonical_json(self, &mut out)?;
        out.extend_from_slice(suffix);
        debug_assert!(out.len() <= cap);
        Ok(out)
    }

    pub fn to_canonical_string(&self) -> Result<String, JsonError> {
        let bytes = self.to_canonical_bytes()?;
        Ok(String::from_utf8(bytes).expect("canonical JSON is valid UTF-8"))
    }

    /// Serialize as pretty-printed JSON (sorted keys, 2-space indent, trailing newline).
    pub fn to_pretty_bytes(&self) -> Result<Vec<u8>, JsonError> {
        let mut out = Vec::new();
        write_pretty(self, &mut out, 0)?;
        out.push(b'\n');
        Ok(out)
    }

    /// Serialize with standard spaced separators (`", "` and `": "`), sorted keys, ASCII-escaped.
    pub fn to_standard_string(&self) -> Result<String, JsonError> {
        let mut out = Vec::new();
        write_inline::<true>(self, &mut out, 0, usize::MAX)?;
        Ok(String::from_utf8(out).expect("standard JSON is valid UTF-8"))
    }
}

/// Check that a decimal `policyId` is in `1..=2^256 - 1`, with no sign or leading zeros.
pub(crate) fn is_valid_policy_id_str(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_U256_DECIMAL.len() || !matches!(s.as_bytes()[0], b'1'..=b'9') {
        return false;
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    s.len() < MAX_U256_DECIMAL.len() || s <= MAX_U256_DECIMAL
}

pub(crate) fn has_exact_keys(obj: &BTreeMap<String, JsonValue>, expected: &[&str]) -> bool {
    obj.len() == expected.len() && expected.iter().all(|k| obj.contains_key(*k))
}

pub(crate) fn has_exact_keys_with_extra(
    obj: &BTreeMap<String, JsonValue>,
    required: &[&str],
    extra: Option<&str>,
) -> bool {
    let expected_len = required.len() + usize::from(extra.is_some());
    obj.len() == expected_len
        && required.iter().all(|k| obj.contains_key(*k))
        && extra.is_none_or(|ex| obj.contains_key(ex))
}

pub fn parse_unique_json(data: &[u8]) -> Result<JsonValue, JsonError> {
    let text = std::str::from_utf8(data).map_err(|_| JsonError::InvalidJson("Invalid UTF-8"))?;
    let mut parser = Parser::new(text);
    parser.skip_ws();
    let mut value = ZeroizingJsonGuard(parser.parse_value(0)?);
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::InvalidJson("Trailing data"));
    }
    Ok(std::mem::replace(&mut value.0, JsonValue::Null))
}

pub(crate) fn canonical_size_bounds(value: &JsonValue) -> Result<(usize, usize), JsonError> {
    canonical_size_bounds_inner(value, 0)
}

pub(crate) fn canonical_size_upper_bound(value: &JsonValue) -> Result<usize, JsonError> {
    canonical_size_bounds_inner(value, 0).map(|(_, upper)| upper)
}

/// Write compact canonical JSON UTF-8 bytes into an already-sized byte buffer.
pub(crate) fn write_canonical_json(value: &JsonValue, out: &mut Vec<u8>) -> Result<(), JsonError> {
    write_inline::<false>(value, out, 0, usize::MAX)
}

/// Write compact canonical JSON UTF-8 bytes into `out`, returning an error before growing
/// `out` past `max_len`.
pub(crate) fn write_canonical_json_bounded(
    value: &JsonValue,
    out: &mut Vec<u8>,
    max_len: usize,
) -> Result<(), JsonError> {
    if out.len() > max_len {
        return Err(JsonError::InvalidJson("JSON output exceeds size limit"));
    }
    write_inline::<false>(value, out, 0, max_len)
}

/// Append compact canonical JSON UTF-8 bytes directly onto an existing byte buffer.
pub(crate) fn append_canonical_json(value: &JsonValue, out: &mut Vec<u8>) -> Result<(), JsonError> {
    out.reserve(canonical_size_upper_bound(value)?);
    write_inline::<false>(value, out, 0, usize::MAX)
}

pub fn canonical_json(value: &JsonValue) -> Result<Vec<u8>, JsonError> {
    value.to_canonical_bytes()
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_null(),
            Some(b't') => self.parse_true(),
            Some(b'f') => self.parse_false(),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b'N' | b'I') => Err(JsonError::InvalidConstant),
            _ => Err(JsonError::InvalidJson("Unexpected token")),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), JsonError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(JsonError::InvalidJson("Unexpected literal"))
        }
    }

    fn parse_null(&mut self) -> Result<JsonValue, JsonError> {
        self.expect_bytes(b"null")?;
        Ok(JsonValue::Null)
    }

    fn parse_true(&mut self) -> Result<JsonValue, JsonError> {
        self.expect_bytes(b"true")?;
        Ok(JsonValue::Bool(true))
    }

    fn parse_false(&mut self) -> Result<JsonValue, JsonError> {
        self.expect_bytes(b"false")?;
        Ok(JsonValue::Bool(false))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthExceeded);
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut guard = ZeroizingJsonGuard(JsonValue::Array(Vec::new()));
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(std::mem::replace(&mut guard.0, JsonValue::Null));
        }
        loop {
            let val = self.parse_value(depth)?;
            if let JsonValue::Array(ref mut items) = guard.0 {
                items.push(val);
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(std::mem::replace(&mut guard.0, JsonValue::Null));
                }
                _ => return Err(JsonError::InvalidJson("Expected ',' or ']'")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthExceeded);
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut guard = ZeroizingJsonGuard(JsonValue::Object(BTreeMap::new()));
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(std::mem::replace(&mut guard.0, JsonValue::Null));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JsonError::InvalidJson("Expected object key"));
            }
            let mut key = Zeroizing::new(self.parse_string()?);
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JsonError::InvalidJson("Expected ':'"));
            }
            self.pos += 1;
            let mut val = ZeroizingJsonGuard(self.parse_value(depth)?);
            if let JsonValue::Object(ref mut map) = guard.0 {
                if map.contains_key(key.as_str()) {
                    return Err(JsonError::DuplicateKey(String::new()));
                }
                map.insert(
                    std::mem::take(&mut *key),
                    std::mem::replace(&mut val.0, JsonValue::Null),
                );
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(std::mem::replace(&mut guard.0, JsonValue::Null));
                }
                _ => return Err(JsonError::InvalidJson("Expected ',' or '}'")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.pos += 1; // opening '"'
        let start = self.pos;
        // Scan unescaped spans in bulk. They are common in multi-megabyte base64 strings.
        self.pos += scan_unescaped_prefix(&self.bytes[self.pos..], false);
        if self.pos >= self.bytes.len() {
            return Err(JsonError::InvalidJson("Unterminated string"));
        }
        match self.bytes[self.pos] {
            b'"' => {
                let s = self.text[start..self.pos].to_string();
                self.pos += 1;
                return Ok(s);
            }
            b if b < 0x20 => {
                return Err(JsonError::InvalidJson(
                    "Unescaped control character in string",
                ));
            }
            _ => {} // b'\\'
        }

        // Pre-scan to the closing quote so `out` allocates once at an exact upper bound
        // (every JSON escape decodes to at most its encoded byte length), avoiding
        // unzeroized reallocations of secret strings and scrubbing on mid-string errors.
        let mut scan = self.pos;
        let raw_end = loop {
            scan += scan_unescaped_prefix(&self.bytes[scan..], false);
            if scan >= self.bytes.len() {
                return Err(JsonError::InvalidJson("Unterminated string"));
            }
            match self.bytes[scan] {
                b'"' => break scan,
                b if b < 0x20 => {
                    return Err(JsonError::InvalidJson(
                        "Unescaped control character in string",
                    ));
                }
                _ => {
                    scan += 1;
                    if scan >= self.bytes.len() {
                        return Err(JsonError::InvalidJson("Unterminated escape"));
                    }
                    scan += 1;
                }
            }
        };

        let mut out = Zeroizing::new(String::with_capacity(raw_end - start));
        let mut chunk_start = start;
        while self.pos < self.bytes.len() {
            self.pos += scan_unescaped_prefix(&self.bytes[self.pos..], false);
            if self.pos >= self.bytes.len() {
                return Err(JsonError::InvalidJson("Unterminated string"));
            }
            let b = self.bytes[self.pos];
            if b == b'"' {
                out.push_str(&self.text[chunk_start..self.pos]);
                self.pos += 1;
                debug_assert!(out.len() <= raw_end - start);
                return Ok(std::mem::take(&mut *out));
            }
            if b < 0x20 {
                return Err(JsonError::InvalidJson(
                    "Unescaped control character in string",
                ));
            }
            // Must be b'\\'
            out.push_str(&self.text[chunk_start..self.pos]);
            self.pos += 1;
            let esc = self
                .peek()
                .ok_or(JsonError::InvalidJson("Unterminated escape"))?;
            self.pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000C}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let code = self.parse_hex4()?;
                    if (0xD800..=0xDBFF).contains(&code) {
                        // High surrogate must be followed by \uXXXX low surrogate.
                        if !self.bytes[self.pos..].starts_with(b"\\u") {
                            return Err(JsonError::InvalidJson("Unpaired high surrogate"));
                        }
                        self.pos += 2;
                        let low = self.parse_hex4()?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return Err(JsonError::InvalidJson("Invalid low surrogate"));
                        }
                        let cp = 0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                        let ch = char::from_u32(cp)
                            .ok_or(JsonError::InvalidJson("Invalid Unicode scalar"))?;
                        out.push(ch);
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        return Err(JsonError::InvalidJson("Unpaired low surrogate"));
                    } else {
                        let ch = char::from_u32(code as u32)
                            .ok_or(JsonError::InvalidJson("Invalid Unicode scalar"))?;
                        out.push(ch);
                    }
                }
                _ => return Err(JsonError::InvalidJson("Invalid escape sequence")),
            }
            chunk_start = self.pos;
        }
        Err(JsonError::InvalidJson("Unterminated string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(JsonError::InvalidJson("Truncated \\u escape"));
        }
        let mut val: u16 = 0;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(JsonError::InvalidJson("Invalid hex in \\u")),
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
            if self.peek() == Some(b'I') {
                return Err(JsonError::InvalidConstant);
            }
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(JsonError::InvalidJson("Leading zero in number"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JsonError::InvalidJson("Invalid number")),
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidJson("Expected digit after decimal point"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidJson("Expected digit in exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let slice = &self.text[start..self.pos];
        if is_float {
            let f: f64 = slice
                .parse()
                .map_err(|_| JsonError::InvalidJson("Invalid float"))?;
            if !f.is_finite() {
                return Err(JsonError::InvalidConstant);
            }
            Ok(JsonValue::Float(f))
        } else {
            let canonical = if slice == "-0" {
                "0".to_string()
            } else {
                slice.to_string()
            };
            Ok(JsonValue::Int(canonical))
        }
    }
}

#[inline]
fn check_write_bound(out: &[u8], additional: usize, max_len: usize) -> Result<(), JsonError> {
    match max_len.checked_sub(out.len()) {
        Some(remaining) if additional <= remaining => Ok(()),
        _ => Err(JsonError::InvalidJson("JSON output exceeds size limit")),
    }
}

#[inline]
fn push_byte(out: &mut Vec<u8>, b: u8, max_len: usize) -> Result<(), JsonError> {
    check_write_bound(out, 1, max_len)?;
    out.push(b);
    Ok(())
}

#[inline]
fn extend_bytes(out: &mut Vec<u8>, slice: &[u8], max_len: usize) -> Result<(), JsonError> {
    check_write_bound(out, slice.len(), max_len)?;
    out.extend_from_slice(slice);
    Ok(())
}

fn push_u_escape(out: &mut Vec<u8>, code: u16, max_len: usize) -> Result<(), JsonError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let esc = [
        b'\\',
        b'u',
        HEX[((code >> 12) & 0xf) as usize],
        HEX[((code >> 8) & 0xf) as usize],
        HEX[((code >> 4) & 0xf) as usize],
        HEX[(code & 0xf) as usize],
    ];
    extend_bytes(out, &esc, max_len)
}

/// Scan eight bytes at a time with SWAR and return the length before the first byte
/// that needs escaping. Stop at control bytes, quotes, and backslashes, or at bytes
/// `>= 0x80` when `stop_non_ascii` is set. This uses safe Rust.
#[inline]
fn scan_unescaped_prefix(bytes: &[u8], stop_non_ascii: bool) -> usize {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const CTRL: u64 = 0x2020_2020_2020_2020;
    const QUOTE: u64 = 0x2222_2222_2222_2222;
    const BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

    let mut i = 0;
    for &chunk in bytes.as_chunks::<8>().0 {
        let w = u64::from_ne_bytes(chunk);
        let has_ctrl = w.wrapping_sub(CTRL) & !w & HI;
        let q = w ^ QUOTE;
        let has_quote = q.wrapping_sub(LO) & !q & HI;
        let bs = w ^ BACKSLASH;
        let has_bs = bs.wrapping_sub(LO) & !bs & HI;
        let mut mask = has_ctrl | has_quote | has_bs;
        if stop_non_ascii {
            mask |= w & HI;
        }
        if mask != 0 {
            break;
        }
        i += 8;
    }
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 || b == b'"' || b == b'\\' || (stop_non_ascii && b >= 0x80) {
            break;
        }
        i += 1;
    }
    i
}

fn write_escaped_string(
    s: &str,
    out: &mut Vec<u8>,
    escape_non_ascii: bool,
    max_len: usize,
) -> Result<(), JsonError> {
    push_byte(out, b'"', max_len)?;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let run = scan_unescaped_prefix(&bytes[i..], escape_non_ascii);
        if run > 0 {
            extend_bytes(out, &bytes[i..i + run], max_len)?;
            i += run;
            if i >= bytes.len() {
                break;
            }
        }
        let b = bytes[i];
        if b < 0x80 {
            match b {
                b'"' => extend_bytes(out, b"\\\"", max_len)?,
                b'\\' => extend_bytes(out, b"\\\\", max_len)?,
                0x08 => extend_bytes(out, b"\\b", max_len)?,
                0x0C => extend_bytes(out, b"\\f", max_len)?,
                b'\n' => extend_bytes(out, b"\\n", max_len)?,
                b'\r' => extend_bytes(out, b"\\r", max_len)?,
                b'\t' => extend_bytes(out, b"\\t", max_len)?,
                _ => push_u_escape(out, b as u16, max_len)?,
            }
            i += 1;
        } else {
            let ch = s[i..].chars().next().unwrap();
            let cp = ch as u32;
            if cp <= 0xFFFF {
                push_u_escape(out, cp as u16, max_len)?;
            } else {
                let adj = cp - 0x10000;
                let hi = (0xD800 + (adj >> 10)) as u16;
                let lo = (0xDC00 + (adj & 0x3FF)) as u16;
                push_u_escape(out, hi, max_len)?;
                push_u_escape(out, lo, max_len)?;
            }
            i += ch.len_utf8();
        }
    }
    push_byte(out, b'"', max_len)
}

struct StackFloatBuf {
    buf: [u8; 32],
    len: usize,
}

impl StackFloatBuf {
    fn new() -> Self {
        Self {
            buf: [0u8; 32],
            len: 0,
        }
    }

    #[inline]
    fn push(&mut self, b: u8) {
        self.buf[self.len] = b;
        self.len += 1;
    }

    #[inline]
    fn extend_from_slice(&mut self, slice: &[u8]) {
        self.buf[self.len..self.len + slice.len()].copy_from_slice(slice);
        self.len += slice.len();
    }

    #[inline]
    fn push_zeros(&mut self, count: usize) {
        self.buf[self.len..self.len + count].fill(b'0');
        self.len += count;
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Format a finite `f64` using shortest round-trip decimal representation
/// (fixed decimal for exponents in `-4..16`, scientific `e+dd`/`e-dd` outside).
fn format_canonical_float(f: f64) -> Result<StackFloatBuf, JsonError> {
    if !f.is_finite() {
        return Err(JsonError::InvalidConstant);
    }
    let mut out = StackFloatBuf::new();
    if f == 0.0 {
        if f.is_sign_negative() {
            out.extend_from_slice(b"-0.0");
        } else {
            out.extend_from_slice(b"0.0");
        }
        return Ok(out);
    }
    let mut buf = ryu::Buffer::new();
    let raw = buf.format_finite(f);
    // Parse ryu's output into sign, significant digits (no decimal point), and base-10 exponent
    // where value = sign * 0.<digits> * 10^(exp10 + 1) => scientific form d0.d1...e<exp10>.
    let (neg, unsigned) = if let Some(rest) = raw.strip_prefix('-') {
        (true, rest)
    } else {
        (false, raw)
    };
    let (mantissa_str, raw_exp) = match unsigned.split_once('e') {
        Some((m, e)) => (m, e.parse::<i32>().unwrap_or(0)),
        None => (unsigned, 0),
    };
    let mut digits = [0u8; 32];
    let mut dlen = 0usize;
    let mut decimal_pos: Option<usize> = None;
    for (idx, &b) in mantissa_str.as_bytes().iter().enumerate() {
        if b == b'.' {
            decimal_pos = Some(idx);
        } else {
            digits[dlen] = b;
            dlen += 1;
        }
    }
    let int_digits = decimal_pos.unwrap_or(dlen) as i32;
    let digits = &digits[..dlen];
    // Strip leading zeros to find first significant digit.
    let leading_zeros = digits.iter().take_while(|&&b| b == b'0').count();
    let mut sig = &digits[leading_zeros..];
    while sig.last() == Some(&b'0') {
        sig = &sig[..sig.len() - 1];
    }
    // Exponent of the leading significant digit:
    let exp = raw_exp + int_digits - 1 - leading_zeros as i32;

    if neg {
        out.push(b'-');
    }

    // Switch to scientific notation when exp >= 16 or exp < -4.
    if !(-4..16).contains(&exp) {
        out.push(sig[0]);
        if sig.len() > 1 {
            out.push(b'.');
            out.extend_from_slice(&sig[1..]);
        }
        out.push(b'e');
        let abs_exp = if exp >= 0 {
            out.push(b'+');
            exp as u32
        } else {
            out.push(b'-');
            (-exp) as u32
        };
        if abs_exp < 10 {
            out.push(b'0');
            out.push(b'0' + abs_exp as u8);
        } else if abs_exp < 100 {
            out.push(b'0' + (abs_exp / 10) as u8);
            out.push(b'0' + (abs_exp % 10) as u8);
        } else {
            out.push(b'0' + (abs_exp / 100) as u8);
            out.push(b'0' + ((abs_exp / 10) % 10) as u8);
            out.push(b'0' + (abs_exp % 10) as u8);
        }
    } else if exp >= 0 {
        let int_len = (exp + 1) as usize;
        if sig.len() <= int_len {
            out.extend_from_slice(sig);
            out.push_zeros(int_len - sig.len());
            out.extend_from_slice(b".0");
        } else {
            out.extend_from_slice(&sig[..int_len]);
            out.push(b'.');
            out.extend_from_slice(&sig[int_len..]);
        }
    } else {
        out.extend_from_slice(b"0.");
        out.push_zeros((-exp - 1) as usize);
        out.extend_from_slice(sig);
    }
    Ok(out)
}

fn write_canonical_float(f: f64, out: &mut Vec<u8>, max_len: usize) -> Result<(), JsonError> {
    let formatted = format_canonical_float(f)?;
    extend_bytes(out, formatted.as_slice(), max_len)
}

#[inline]
fn add_size(a: usize, b: usize) -> Result<usize, JsonError> {
    a.checked_add(b)
        .ok_or(JsonError::InvalidJson("JSON size overflow"))
}

fn canonical_str_len(s: &str) -> Result<usize, JsonError> {
    let bytes = s.as_bytes();
    let mut len = add_size(bytes.len(), 2)?;
    let mut i = 0;
    while i < bytes.len() {
        i += scan_unescaped_prefix(&bytes[i..], false);
        if i >= bytes.len() {
            break;
        }
        let extra = match bytes[i] {
            b'"' | b'\\' | 0x08 | 0x0C | b'\n' | b'\r' | b'\t' => 1,
            _ => 5,
        };
        len = add_size(len, extra)?;
        i += 1;
    }
    Ok(len)
}

/// Compute `(lower_bound, upper_bound)` for compact canonical JSON UTF-8 length,
/// enforcing `MAX_JSON_DEPTH` first. Exact for all variants except `Float` (`3..=24` bytes).
fn canonical_size_bounds_inner(
    value: &JsonValue,
    depth: usize,
) -> Result<(usize, usize), JsonError> {
    let bounds = match value {
        JsonValue::Null => (4, 4),
        JsonValue::Bool(true) => (4, 4),
        JsonValue::Bool(false) => (5, 5),
        JsonValue::Int(s) => (s.len(), s.len()),
        JsonValue::Float(f) => {
            if !f.is_finite() {
                return Err(JsonError::InvalidConstant);
            }
            (3, 24)
        }
        JsonValue::String(s) => {
            let n = canonical_str_len(s)?;
            (n, n)
        }
        JsonValue::Array(arr) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(JsonError::DepthExceeded);
            }
            let mut min_total = 2usize;
            let mut max_total = 2usize;
            for (i, v) in arr.iter().enumerate() {
                if i > 0 {
                    min_total = add_size(min_total, 1)?;
                    max_total = add_size(max_total, 1)?;
                }
                let (v_min, v_max) = canonical_size_bounds_inner(v, depth + 1)?;
                min_total = add_size(min_total, v_min)?;
                max_total = add_size(max_total, v_max)?;
            }
            (min_total, max_total)
        }
        JsonValue::Object(map) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(JsonError::DepthExceeded);
            }
            let mut min_total = 2usize;
            let mut max_total = 2usize;
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    min_total = add_size(min_total, 1)?;
                    max_total = add_size(max_total, 1)?;
                }
                let k_len = add_size(canonical_str_len(k)?, 1)?;
                let (v_min, v_max) = canonical_size_bounds_inner(v, depth + 1)?;
                min_total = add_size(min_total, add_size(k_len, v_min)?)?;
                max_total = add_size(max_total, add_size(k_len, v_max)?)?;
            }
            (min_total, max_total)
        }
    };
    Ok(bounds)
}

fn write_scalar(
    value: &JsonValue,
    out: &mut Vec<u8>,
    escape_non_ascii: bool,
    max_len: usize,
) -> Result<(), JsonError> {
    match value {
        JsonValue::Null => extend_bytes(out, b"null", max_len)?,
        JsonValue::Bool(true) => extend_bytes(out, b"true", max_len)?,
        JsonValue::Bool(false) => extend_bytes(out, b"false", max_len)?,
        JsonValue::Int(s) => extend_bytes(out, s.as_bytes(), max_len)?,
        JsonValue::Float(f) => write_canonical_float(*f, out, max_len)?,
        JsonValue::String(s) => write_escaped_string(s, out, escape_non_ascii, max_len)?,
        JsonValue::Array(_) | JsonValue::Object(_) => unreachable!(),
    }
    Ok(())
}

fn write_inline<const SPACED: bool>(
    value: &JsonValue,
    out: &mut Vec<u8>,
    depth: usize,
    max_len: usize,
) -> Result<(), JsonError> {
    match value {
        JsonValue::Array(arr) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(JsonError::DepthExceeded);
            }
            push_byte(out, b'[', max_len)?;
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    extend_bytes(out, if SPACED { b", " } else { b"," }, max_len)?;
                }
                write_inline::<SPACED>(item, out, depth + 1, max_len)?;
            }
            push_byte(out, b']', max_len)?;
        }
        JsonValue::Object(map) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(JsonError::DepthExceeded);
            }
            push_byte(out, b'{', max_len)?;
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    extend_bytes(out, if SPACED { b", " } else { b"," }, max_len)?;
                }
                write_escaped_string(k, out, SPACED, max_len)?;
                extend_bytes(out, if SPACED { b": " } else { b":" }, max_len)?;
                write_inline::<SPACED>(v, out, depth + 1, max_len)?;
            }
            push_byte(out, b'}', max_len)?;
        }
        _ => write_scalar(value, out, SPACED, max_len)?,
    }
    Ok(())
}

fn write_pretty(value: &JsonValue, out: &mut Vec<u8>, depth: usize) -> Result<(), JsonError> {
    match value {
        JsonValue::Array(arr) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(JsonError::DepthExceeded);
            }
            if arr.is_empty() {
                out.extend_from_slice(b"[]");
                return Ok(());
            }
            out.extend_from_slice(b"[\n");
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b",\n");
                }
                out.resize(out.len() + ((depth + 1) * 2), b' ');
                write_pretty(item, out, depth + 1)?;
            }
            out.push(b'\n');
            out.resize(out.len() + (depth * 2), b' ');
            out.push(b']');
        }
        JsonValue::Object(map) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(JsonError::DepthExceeded);
            }
            if map.is_empty() {
                out.extend_from_slice(b"{}");
                return Ok(());
            }
            out.extend_from_slice(b"{\n");
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b",\n");
                }
                out.resize(out.len() + ((depth + 1) * 2), b' ');
                write_escaped_string(k, out, true, usize::MAX)?;
                out.extend_from_slice(b": ");
                write_pretty(v, out, depth + 1)?;
            }
            out.push(b'\n');
            out.resize(out.len() + (depth * 2), b' ');
            out.push(b'}');
        }
        _ => write_scalar(value, out, true, usize::MAX)?,
    }
    Ok(())
}

/// Recursively scrub strings, integer strings, scalar slots, and object keys in a `JsonValue` in place.
pub(crate) fn zeroize_json_value(value: &mut JsonValue) {
    match value {
        JsonValue::String(s) | JsonValue::Int(s) => s.zeroize(),
        JsonValue::Bool(b) => {
            b.zeroize();
            *value = JsonValue::Null;
        }
        JsonValue::Float(f) => {
            f.zeroize();
            *value = JsonValue::Null;
        }
        JsonValue::Array(items) => {
            for item in items.iter_mut() {
                zeroize_json_value(item);
            }
            items.clear();
        }
        JsonValue::Object(map) => {
            for v in map.values_mut() {
                zeroize_json_value(v);
            }
            for (mut k, _) in std::mem::take(map) {
                k.zeroize();
            }
        }
        JsonValue::Null => {}
    }
}

/// Scrub the string data in a `JsonValue` on drop, including when returning an error.
pub(crate) struct ZeroizingJsonGuard(pub JsonValue);

impl Deref for ZeroizingJsonGuard {
    type Target = JsonValue;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ZeroizingJsonGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizingJsonGuard {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_keys_rejected_at_all_depths() {
        assert!(matches!(
            parse_unique_json(br#"{"a":1,"a":2}"#),
            Err(JsonError::DuplicateKey(_))
        ));
        assert!(matches!(
            parse_unique_json(br#"{"outer":{"x":1,"x":1}}"#),
            Err(JsonError::DuplicateKey(_))
        ));
        assert!(matches!(
            parse_unique_json(br#"[{"a":1,"b":2,"a":3}]"#),
            Err(JsonError::DuplicateKey(_))
        ));
    }

    #[test]
    fn policy_id_u256_bounds() {
        assert!(JsonValue::int_u64(1).is_valid_policy_id());
        assert!(JsonValue::Int(MAX_U256_DECIMAL.to_string()).is_valid_policy_id());
        assert!(!JsonValue::Int("0".to_string()).is_valid_policy_id());
        assert!(!JsonValue::Int("-1".to_string()).is_valid_policy_id());
        assert!(!JsonValue::Int(
            "115792089237316195423570985008687907853269984665640564039457584007913129639936"
                .to_string()
        )
        .is_valid_policy_id());
        assert!(!JsonValue::Bool(true).is_valid_policy_id());
        assert!(!JsonValue::String("1".to_string()).is_valid_policy_id());
        assert!(!JsonValue::Float(1.0).is_valid_policy_id());
    }

    #[test]
    fn float_formatting_canonical() {
        let cases = [
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (1.0, "1.0"),
            (1.5, "1.5"),
            (1e-4, "0.0001"),
            (1e-5, "1e-05"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (-1.25e-5, "-1.25e-05"),
        ];
        for (val, expected) in cases {
            let s = JsonValue::Float(val).to_canonical_string().unwrap();
            assert_eq!(s, expected, "for float {val}");
        }
        assert!(JsonValue::Float(f64::NAN).to_canonical_string().is_err());
        assert!(JsonValue::Float(f64::INFINITY)
            .to_canonical_string()
            .is_err());
    }

    #[test]
    fn malformed_numbers_neg_zero_controls_and_escaped_duplicates() {
        for bad in [
            "01",
            "-01",
            "1.",
            "-",
            "1e",
            "1e+",
            "1e-",
            "+1",
            ".5",
            "NaN",
            "Infinity",
            "-Infinity",
            "1e309",
            "-1e309",
        ] {
            assert!(
                parse_unique_json(bad.as_bytes()).is_err(),
                "expected malformed number {bad:?} to fail"
            );
        }

        // -0 normalizes to canonical "0"
        let neg_zero = parse_unique_json(b"-0").unwrap();
        assert_eq!(neg_zero, JsonValue::Int("0".to_string()));
        assert_eq!(neg_zero.to_canonical_string().unwrap(), "0");

        // All unescaped ASCII control characters 0x00..=0x1F rejected inside strings
        for byte in 0x00u8..=0x1Fu8 {
            let mut raw = vec![b'"'];
            raw.push(byte);
            raw.push(b'"');
            assert!(
                parse_unique_json(&raw).is_err(),
                "control byte 0x{byte:02x} must be rejected"
            );
        }

        // Escaped duplicate keys rejected at top-level and nested objects
        assert!(matches!(
            parse_unique_json(br#"{"\u0061":1,"a":2}"#),
            Err(JsonError::DuplicateKey(_))
        ));
        assert!(matches!(
            parse_unique_json(br#"{"x":{"\u0062":1,"b":2}}"#),
            Err(JsonError::DuplicateKey(_))
        ));
    }

    #[test]
    fn utf8_and_surrogates() {
        let v = parse_unique_json(r#"{"s":"αβγ\uD83D\uDE00\n\u2028\u2029"}"#.as_bytes()).unwrap();
        let canonical = v.to_canonical_string().unwrap();
        assert_eq!(canonical, "{\"s\":\"αβγ😀\\n\u{2028}\u{2029}\"}");
        assert!(parse_unique_json(br#"{"bad":"\uD800"}"#).is_err());
        assert!(parse_unique_json(br#"{"bad":"\uDC00"}"#).is_err());
    }

    #[test]
    fn depth_cap_enforced() {
        let deep = "[".repeat(130) + &"]".repeat(130);
        assert!(matches!(
            parse_unique_json(deep.as_bytes()),
            Err(JsonError::DepthExceeded)
        ));
    }

    #[test]
    fn zeroize_json_value_scrubs_nested_keys_and_values() {
        let mut s = JsonValue::String("secret-token".to_string());
        zeroize_json_value(&mut s);
        assert_eq!(s, JsonValue::String(String::new()));

        let mut int_val = JsonValue::Int("123456".to_string());
        zeroize_json_value(&mut int_val);
        assert_eq!(int_val, JsonValue::Int(String::new()));

        let mut nested = parse_unique_json(
            br#"{"secretKey":"super-secret-value","nested":{"innerKey":["arr-secret",42]}}"#,
        )
        .unwrap();
        zeroize_json_value(&mut nested);
        assert_eq!(nested, JsonValue::Object(BTreeMap::new()));

        let mut arr = parse_unique_json(br#"["item1",{"k":"v"}]"#).unwrap();
        zeroize_json_value(&mut arr);
        assert_eq!(arr, JsonValue::Array(Vec::new()));

        let mut guarded =
            ZeroizingJsonGuard(parse_unique_json(br#"{"payloadBase64":"c2VjcmV0"}"#).unwrap());
        assert_eq!(
            guarded.as_object().unwrap()["payloadBase64"].as_str(),
            Some("c2VjcmV0")
        );
        guarded.as_object_mut().unwrap().insert(
            "meta".to_string(),
            JsonValue::String("confidential".to_string()),
        );
        drop(guarded);
    }

    #[test]
    fn append_canonical_json_preserves_prefix_and_matches_canonical() {
        let v = parse_unique_json(
            r#"{"z":[1,true,false,null,-1.25e-5],"a":"hello\n\"αβγ😀\""}"#.as_bytes(),
        )
        .unwrap();
        let expected = canonical_json(&v).unwrap();
        let prefix = b"HEADER\x00\x01NONCE1234567";
        let mut buf = prefix.to_vec();
        append_canonical_json(&v, &mut buf).unwrap();
        assert_eq!(&buf[..prefix.len()], prefix);
        assert_eq!(&buf[prefix.len()..], expected.as_slice());
    }

    #[test]
    fn canonical_zeroizing_never_reallocates_on_escapes_floats_or_deep_nesting() {
        // Build deeply nested object (> 8 levels) containing heavy control-char escapes & worst-case floats.
        let mut inner = BTreeMap::new();
        inner.insert(
            "esc\"\\\n\r\t\x00\x1f".to_string(),
            JsonValue::String("\x00\x01\x08\x0c\"\\\n\r\t\x1f".repeat(16)),
        );
        inner.insert(
            "minFloat".to_string(),
            JsonValue::Float(-1.7976931348623157e308),
        );
        inner.insert(
            "tinyFloat".to_string(),
            JsonValue::Float(-1.2345678901234567e-308),
        );
        inner.insert(
            "fixedFloat".to_string(),
            JsonValue::Float(-0.00012345678901234567),
        );
        let mut v = JsonValue::Object(inner);
        for _ in 0..20 {
            let mut wrap = BTreeMap::new();
            wrap.insert("nested".to_string(), v);
            v = JsonValue::Object(wrap);
        }

        let bound = canonical_size_upper_bound(&v).unwrap();
        let mut pre = Zeroizing::new(Vec::with_capacity(bound + 1));
        let ptr_before = pre.as_ptr();
        write_canonical_json(&v, &mut pre).unwrap();
        pre.push(b'\n');
        assert_eq!(
            pre.as_ptr(),
            ptr_before,
            "pre-sized zeroizing buffer must never reallocate"
        );
        assert!(pre.len() <= bound + 1);

        let via_helper = v.to_canonical_zeroizing_with_suffix(b"\n").unwrap();
        assert_eq!(&*via_helper, &*pre);
        assert_eq!(
            &via_helper[..via_helper.len() - 1],
            canonical_json(&v).unwrap().as_slice()
        );
        assert_eq!(via_helper.capacity(), bound + 1);
    }

    #[test]
    fn float_partial_eq_matches_canonical_bytes_for_signed_zero() {
        assert_ne!(JsonValue::Float(-0.0), JsonValue::Float(0.0));
        assert_eq!(JsonValue::Float(0.0), JsonValue::Float(0.0));
        assert_eq!(JsonValue::Float(-0.0), JsonValue::Float(-0.0));
        assert_ne!(
            canonical_json(&JsonValue::Float(-0.0)).unwrap(),
            canonical_json(&JsonValue::Float(0.0)).unwrap()
        );
    }

    #[test]
    fn zeroize_json_value_scrubs_scalar_bool_and_float_slots() {
        let mut f = JsonValue::Float(42.5);
        zeroize_json_value(&mut f);
        assert_eq!(f, JsonValue::Null);

        let mut b = JsonValue::Bool(true);
        zeroize_json_value(&mut b);
        assert_eq!(b, JsonValue::Null);
    }

    #[test]
    fn escaped_string_and_mid_parse_errors_stay_valid_and_bounded() {
        // Large escaped string decodes accurately with single pre-sized allocation.
        let raw = format!(
            "{{\"secret\":\"{}\"}}",
            "abc\\\"\\\\\\n\\t\\u0041\\uD83D\\uDE00".repeat(256)
        );
        let parsed = parse_unique_json(raw.as_bytes()).unwrap();
        let expected_unit = "abc\"\\\n\tA😀";
        assert_eq!(
            parsed.as_object().unwrap()["secret"].as_str(),
            Some(expected_unit.repeat(256).as_str())
        );

        // Mid-parse errors (duplicate key, invalid escape, trailing bytes) return Err cleanly.
        let dup_err = parse_unique_json(br#"{"secret-dup-key":"secret","secret-dup-key":"dup"}"#)
            .unwrap_err();
        assert_eq!(dup_err, JsonError::DuplicateKey(String::new()));
        assert!(!dup_err.to_string().contains("secret-dup-key"));
        assert!(parse_unique_json(br#"{"a":"secret\u123"}"#).is_err());
        assert!(parse_unique_json(br#"{"a":"secret"} trailing"#).is_err());

        // canonical_size_bounds lower/upper bracket actual canonical byte length.
        let v = parse_unique_json(br#"{"f":[0.0,-1.7976931348623157e308],"s":"\u0000\n"}"#).unwrap();
        let actual = canonical_json(&v).unwrap().len();
        let (lo, hi) = canonical_size_bounds(&v).unwrap();
        assert!(lo <= actual && actual <= hi, "lo={lo} actual={actual} hi={hi}");
    }

    #[test]
    fn write_canonical_json_bounded_never_grows_past_max_len() {
        let floats = JsonValue::Array(vec![JsonValue::Float(-1.7976931348623157e308); 32]);
        let expected = canonical_json(&floats).unwrap();
        let (lo, hi) = canonical_size_bounds(&floats).unwrap();
        assert!(lo < expected.len() && expected.len() <= hi);

        // Exact limit succeeds without reallocating.
        let mut exact_buf = Zeroizing::new(Vec::with_capacity(expected.len()));
        let ptr_before = exact_buf.as_ptr();
        write_canonical_json_bounded(&floats, &mut exact_buf, expected.len()).unwrap();
        assert_eq!(exact_buf.as_ptr(), ptr_before);
        assert_eq!(&*exact_buf, &expected);

        // One byte short fails cleanly before growing past max_len (no reallocation).
        let limit = expected.len() - 1;
        let mut short_buf = Zeroizing::new(Vec::with_capacity(limit));
        let ptr_before = short_buf.as_ptr();
        let cap_before = short_buf.capacity();
        assert!(write_canonical_json_bounded(&floats, &mut short_buf, limit).is_err());
        assert_eq!(short_buf.as_ptr(), ptr_before);
        assert_eq!(short_buf.capacity(), cap_before);
        assert!(short_buf.len() <= limit);

        // Pre-populated buffer exceeding max_len fails immediately without mutating buffer.
        let mut pre = vec![b'x'; 10];
        assert!(write_canonical_json_bounded(&JsonValue::Null, &mut pre, 5).is_err());
        assert_eq!(pre.len(), 10);

        // Oversized policyId rejected cleanly.
        assert!(!is_valid_policy_id_str(&"9".repeat(10_000)));
        assert!(!is_valid_policy_id_str("01"));
        assert!(!is_valid_policy_id_str("0"));
        assert!(!is_valid_policy_id_str("-1"));

        // Non-finite floats fail fast during size-bound computation before allocation.
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                canonical_size_bounds(&JsonValue::Float(bad)),
                Err(JsonError::InvalidConstant)
            );
            let nested = json_obj! { "f" => JsonValue::Array(vec![JsonValue::Float(bad)]) };
            assert_eq!(
                canonical_size_bounds(&nested),
                Err(JsonError::InvalidConstant)
            );
        }
    }

    #[test]
    fn depth_boundary_matches_parser_for_empty_and_scalar_containers() {
        let nest_array = |mut v: JsonValue, levels: usize| {
            for _ in 0..levels {
                v = JsonValue::Array(vec![v]);
            }
            v
        };
        let nest_object = |mut v: JsonValue, levels: usize| {
            for _ in 0..levels {
                v = json_obj! { "a" => v };
            }
            v
        };

        let ok_cases = [
            nest_array(JsonValue::Array(Vec::new()), MAX_JSON_DEPTH - 1),
            nest_array(JsonValue::int_u64(1), MAX_JSON_DEPTH),
            nest_object(JsonValue::Object(BTreeMap::new()), MAX_JSON_DEPTH - 1),
            nest_object(JsonValue::int_u64(1), MAX_JSON_DEPTH),
        ];
        for (idx, value) in ok_cases.iter().enumerate() {
            let (lo, hi) = canonical_size_bounds(value).expect("depth 128 bounds");
            let canon = canonical_json(value).expect("depth 128 canonical");
            assert!(lo <= canon.len() && canon.len() <= hi, "case {idx}");
            let mut bounded = Vec::new();
            write_canonical_json_bounded(value, &mut bounded, canon.len())
                .expect("depth 128 bounded write");
            assert_eq!(bounded, canon);
            let parsed = parse_unique_json(&canon).expect("depth 128 parse round-trip");
            assert_eq!(&parsed, value, "case {idx}");
            assert!(value.to_pretty_bytes().is_ok(), "case {idx}");
            assert!(value.to_standard_string().is_ok(), "case {idx}");
        }

        let err_cases = [
            nest_array(JsonValue::Array(Vec::new()), MAX_JSON_DEPTH),
            nest_array(JsonValue::int_u64(1), MAX_JSON_DEPTH + 1),
            nest_object(JsonValue::Object(BTreeMap::new()), MAX_JSON_DEPTH),
            nest_object(JsonValue::int_u64(1), MAX_JSON_DEPTH + 1),
        ];
        for (idx, value) in err_cases.iter().enumerate() {
            assert_eq!(
                canonical_size_bounds(value),
                Err(JsonError::DepthExceeded),
                "size bounds case {idx}"
            );
            assert_eq!(
                canonical_json(value),
                Err(JsonError::DepthExceeded),
                "canonical case {idx}"
            );
            let mut bounded = Vec::new();
            assert_eq!(
                write_canonical_json_bounded(value, &mut bounded, usize::MAX),
                Err(JsonError::DepthExceeded),
                "bounded case {idx}"
            );
            assert_eq!(
                value.to_pretty_bytes(),
                Err(JsonError::DepthExceeded),
                "pretty case {idx}"
            );
            assert_eq!(
                value.to_standard_string(),
                Err(JsonError::DepthExceeded),
                "standard case {idx}"
            );
        }

        let raw_err_cases = [
            format!("{}{}", "[".repeat(MAX_JSON_DEPTH + 1), "]".repeat(MAX_JSON_DEPTH + 1)),
            format!("{}1{}", "[".repeat(MAX_JSON_DEPTH + 1), "]".repeat(MAX_JSON_DEPTH + 1)),
            format!("{}{{}}{}", "{\"a\":".repeat(MAX_JSON_DEPTH), "}".repeat(MAX_JSON_DEPTH)),
            format!("{}1{}", "{\"a\":".repeat(MAX_JSON_DEPTH + 1), "}".repeat(MAX_JSON_DEPTH + 1)),
        ];
        for raw in raw_err_cases {
            assert_eq!(parse_unique_json(raw.as_bytes()), Err(JsonError::DepthExceeded));
        }
    }
}
