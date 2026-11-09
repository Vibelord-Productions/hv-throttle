//! A small JSON reader over an argument text (RFC 8259), for the schema
//! check and the top-level key scan of [`super::schema`].
//!
//! It reads values in place and builds no JSON tree: the caller asks for the
//! next value's kind and reads a string, a number or a literal, or skips a
//! whole value. Skipping keeps its open containers on a heap stack, so a
//! deeply nested value cannot overflow the call stack.

/// The kind of the next JSON value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// An object.
    Object,
    /// An array.
    Array,
    /// A string.
    String,
    /// A number.
    Number,
    /// `true` or `false`.
    Bool,
    /// `null`.
    Null,
}

/// The text is not JSON at the reader's position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Malformed;

/// The first UTF-16 high surrogate (RFC 8259 section 7).
const HIGH_SURROGATES: std::ops::RangeInclusive<u32> = 0xD800..=0xDBFF;
/// The UTF-16 low surrogates (RFC 8259 section 7).
const LOW_SURROGATES: std::ops::RangeInclusive<u32> = 0xDC00..=0xDFFF;
/// The first code point a surrogate pair spells (RFC 8259 section 7).
const SUPPLEMENTARY_BASE: u32 = 0x1_0000;
/// The bits one surrogate carries (RFC 8259 section 7).
const SURROGATE_BITS: u32 = 10;
/// The hex digits of one `\u` escape (RFC 8259 section 7).
const ESCAPE_DIGITS: usize = 4;

/// A cursor over one JSON text.
pub(crate) struct Reader<'a> {
    text: &'a str,
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// A reader at the start of `text`.
    pub(crate) fn new(text: &'a str) -> Reader<'a> {
        Reader {
            text,
            bytes: text.as_bytes(),
            at: 0,
        }
    }

    fn skip_space(&mut self) {
        while let Some(byte) = self.bytes.get(self.at) {
            if matches!(byte, b' ' | b'\t' | b'\n' | b'\r') {
                self.at += 1;
            } else {
                break;
            }
        }
    }

    /// Whether only whitespace is left.
    pub(crate) fn at_end(&mut self) -> bool {
        self.skip_space();
        self.at == self.bytes.len()
    }

    /// The kind of the next value, without reading it.
    pub(crate) fn peek_kind(&mut self) -> Result<Kind, Malformed> {
        self.skip_space();
        match self.bytes.get(self.at) {
            Some(b'{') => Ok(Kind::Object),
            Some(b'[') => Ok(Kind::Array),
            Some(b'"') => Ok(Kind::String),
            Some(b'-' | b'0'..=b'9') => Ok(Kind::Number),
            Some(b't' | b'f') => Ok(Kind::Bool),
            Some(b'n') => Ok(Kind::Null),
            _ => Err(Malformed),
        }
    }

    /// Read `byte` when it comes next, after whitespace.
    pub(crate) fn eat(&mut self, byte: u8) -> bool {
        self.skip_space();
        if self.bytes.get(self.at) == Some(&byte) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    /// Read `byte`, which must come next after whitespace.
    pub(crate) fn expect(&mut self, byte: u8) -> Result<(), Malformed> {
        if self.eat(byte) {
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    /// Read a string and decode its escapes.
    pub(crate) fn string(&mut self) -> Result<String, Malformed> {
        self.expect(b'"')?;
        let mut out = String::new();
        let mut start = self.at;
        loop {
            let byte = *self.bytes.get(self.at).ok_or(Malformed)?;
            match byte {
                b'"' => {
                    out.push_str(&self.text[start..self.at]);
                    self.at += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&self.text[start..self.at]);
                    self.at += 1;
                    let escape = *self.bytes.get(self.at).ok_or(Malformed)?;
                    self.at += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.unicode_escape()?),
                        _ => return Err(Malformed),
                    }
                    start = self.at;
                }
                0x00..=0x1f => return Err(Malformed),
                _ => self.at += 1,
            }
        }
    }

    /// The four hex digits after `\u`.
    fn hex4(&mut self) -> Result<u32, Malformed> {
        let digits = self
            .text
            .get(self.at..self.at + ESCAPE_DIGITS)
            .ok_or(Malformed)?;
        if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Malformed);
        }
        let value = u32::from_str_radix(digits, 16).map_err(|_| Malformed)?;
        self.at += ESCAPE_DIGITS;
        Ok(value)
    }

    /// The character of a `\u` escape, joining a surrogate pair. A lone
    /// surrogate is malformed.
    fn unicode_escape(&mut self) -> Result<char, Malformed> {
        let first = self.hex4()?;
        if LOW_SURROGATES.contains(&first) {
            return Err(Malformed);
        }
        if !HIGH_SURROGATES.contains(&first) {
            return char::from_u32(first).ok_or(Malformed);
        }
        if self.bytes.get(self.at) != Some(&b'\\') || self.bytes.get(self.at + 1) != Some(&b'u') {
            return Err(Malformed);
        }
        self.at += 2;
        let second = self.hex4()?;
        if !LOW_SURROGATES.contains(&second) {
            return Err(Malformed);
        }
        let high = first - HIGH_SURROGATES.start();
        let low = second - LOW_SURROGATES.start();
        char::from_u32(SUPPLEMENTARY_BASE + ((high << SURROGATE_BITS) | low)).ok_or(Malformed)
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while self.bytes.get(self.at).is_some_and(u8::is_ascii_digit) {
            self.at += 1;
        }
        self.at - start
    }

    /// Read a number and return its text.
    pub(crate) fn number(&mut self) -> Result<&'a str, Malformed> {
        self.skip_space();
        let start = self.at;
        if self.bytes.get(self.at) == Some(&b'-') {
            self.at += 1;
        }
        match self.bytes.get(self.at) {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(Malformed),
        }
        if self.bytes.get(self.at) == Some(&b'.') {
            self.at += 1;
            if self.digits() == 0 {
                return Err(Malformed);
            }
        }
        if matches!(self.bytes.get(self.at), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.bytes.get(self.at), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return Err(Malformed);
            }
        }
        Ok(&self.text[start..self.at])
    }

    /// Read `true`, `false` or `null` (`None`).
    pub(crate) fn literal(&mut self) -> Result<Option<bool>, Malformed> {
        self.skip_space();
        let rest = &self.text[self.at..];
        for (word, value) in [("true", Some(true)), ("false", Some(false)), ("null", None)] {
            if rest.starts_with(word) {
                self.at += word.len();
                return Ok(value);
            }
        }
        Err(Malformed)
    }

    /// Read one object key and its colon.
    pub(crate) fn key(&mut self) -> Result<String, Malformed> {
        let key = self.string()?;
        self.expect(b':')?;
        Ok(key)
    }

    /// Skip one whole value of any kind.
    pub(crate) fn skip_value(&mut self) -> Result<(), Malformed> {
        let mut closers: Vec<u8> = Vec::new();
        loop {
            match self.peek_kind()? {
                Kind::Object => {
                    self.at += 1;
                    if !self.eat(b'}') {
                        self.key()?;
                        closers.push(b'}');
                        continue;
                    }
                }
                Kind::Array => {
                    self.at += 1;
                    if !self.eat(b']') {
                        closers.push(b']');
                        continue;
                    }
                }
                Kind::String => {
                    self.string()?;
                }
                Kind::Number => {
                    self.number()?;
                }
                Kind::Bool | Kind::Null => {
                    self.literal()?;
                }
            }
            // A value ended: close every container it ends, or move on to
            // the next member or element.
            loop {
                let Some(&closer) = closers.last() else {
                    return Ok(());
                };
                if self.eat(b',') {
                    if closer == b'}' {
                        self.key()?;
                    }
                    break;
                }
                self.expect(closer)?;
                closers.pop();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_decode_escapes_and_refuse_control_bytes() {
        let mut reader = Reader::new(r#""a\"b\\c\/\né🚀""#);
        assert_eq!(reader.string().unwrap(), "a\"b\\c/\n\u{e9}\u{1F680}");
        assert!(reader.at_end());
        for bad in [
            "\"a\u{1}b\"",
            r#""\x""#,
            r#""\ud83d""#,
            r#""\ude80""#,
            r#""\u+abc""#,
            "\"open",
        ] {
            assert_eq!(Reader::new(bad).string(), Err(Malformed), "{bad}");
        }
    }

    #[test]
    fn numbers_follow_the_grammar() {
        for good in ["0", "-0", "12", "1.5", "1e9", "-2.5E-3"] {
            let mut reader = Reader::new(good);
            assert_eq!(reader.number(), Ok(good));
            assert!(reader.at_end(), "{good}");
        }
        for bad in ["-", "1.", ".5", "1e", "+1"] {
            let mut reader = Reader::new(bad);
            let read = reader.number();
            assert!(read.is_err() || !reader.at_end(), "{bad}");
        }
    }

    #[test]
    fn skipping_reads_whole_values_and_refuses_broken_ones() {
        let mut reader = Reader::new(r#"{"a": [1, {"b": null}, "x"], "c": true} tail"#);
        reader.skip_value().unwrap();
        assert!(reader.eat(b't'));
        for bad in [
            "[1,]",
            "{\"a\" 1}",
            "{\"a\":1,}",
            "[1 2]",
            "{1: 2}",
            "[[[1]]",
        ] {
            assert_eq!(Reader::new(bad).skip_value(), Err(Malformed), "{bad}");
        }
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert_eq!(Reader::new(&deep).skip_value(), Ok(()));
    }
}
