//! Minimal JSON reader for the checked-in ACVP corpora.
//!
//! The ACVP files use only objects, arrays, strings, integers, booleans, and
//! `null`, so a small dependency-free parser is enough inside tests.

use std::collections::BTreeMap;

/// A parsed JSON value.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Json {
    /// `null`.
    Null,
    /// Boolean.
    Bool(bool),
    /// Integer (ACVP uses no fractions).
    Number(i64),
    /// String.
    String(String),
    /// Array.
    Array(Vec<Json>),
    /// Object.
    Object(BTreeMap<String, Json>),
}

impl Json {
    /// Returns an object member.
    pub(crate) fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Object(map) => map.get(key),
            _ => None,
        }
    }

    /// Returns an array element.
    pub(crate) fn at(&self, index: usize) -> Option<&Json> {
        match self {
            Self::Array(items) => items.get(index),
            _ => None,
        }
    }

    /// Iterates an array.
    pub(crate) fn items(&self) -> &[Json] {
        match self {
            Self::Array(items) => items,
            _ => &[],
        }
    }

    /// Returns a string value.
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    /// Returns a boolean value.
    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// Returns an integer value.
    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(value) => Some(*value),
            _ => None,
        }
    }
}

/// Parses a complete JSON document.
pub(crate) fn parse(text: &str) -> Result<Json, String> {
    let mut parser = Parser {
        bytes: text.as_bytes(),
        position: 0,
    };
    let value = parser.value()?;
    parser.whitespace();
    if parser.position != parser.bytes.len() {
        return Err("trailing JSON bytes".to_owned());
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.position = self.position.saturating_add(1);
        Some(byte)
    }

    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.position = self.position.saturating_add(1);
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.whitespace();
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Json::String),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(format!("unexpected JSON at byte {}", self.position)),
        }
    }

    fn literal(&mut self, text: &str, value: Json) -> Result<Json, String> {
        for expected in text.bytes() {
            if self.bump() != Some(expected) {
                return Err(format!("bad literal at byte {}", self.position));
            }
        }
        Ok(value)
    }

    fn object(&mut self) -> Result<Json, String> {
        if self.bump() != Some(b'{') {
            return Err("expected object".to_owned());
        }
        let mut map = BTreeMap::new();
        self.whitespace();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(Json::Object(map));
        }
        loop {
            self.whitespace();
            let key = self.string()?;
            self.whitespace();
            if self.bump() != Some(b':') {
                return Err("expected colon".to_owned());
            }
            let value = self.value()?;
            map.insert(key, value);
            self.whitespace();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(Json::Object(map)),
                _ => return Err("expected object separator".to_owned()),
            }
        }
    }

    fn array(&mut self) -> Result<Json, String> {
        if self.bump() != Some(b'[') {
            return Err("expected array".to_owned());
        }
        let mut items = Vec::new();
        self.whitespace();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.value()?);
            self.whitespace();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(Json::Array(items)),
                _ => return Err("expected array separator".to_owned()),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err("expected string".to_owned());
        }
        let mut out = String::new();
        loop {
            match self.bump() {
                Some(b'"') => return Ok(out),
                Some(b'\\') => match self.bump() {
                    Some(b'"') => out.push('"'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'/') => out.push('/'),
                    Some(b'n') => out.push('\n'),
                    Some(b't') => out.push('\t'),
                    Some(b'r') => out.push('\r'),
                    _ => return Err("unsupported escape".to_owned()),
                },
                Some(byte) => out.push(char::from(byte)),
                None => return Err("unterminated string".to_owned()),
            }
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.position;
        if self.peek() == Some(b'-') {
            self.position = self.position.saturating_add(1);
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.position = self.position.saturating_add(1);
        }
        let text = self
            .bytes
            .get(start..self.position)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .ok_or_else(|| "bad number".to_owned())?;
        text.parse::<i64>()
            .map(Json::Number)
            .map_err(|_| format!("bad number {text}"))
    }
}
