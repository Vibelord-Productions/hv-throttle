//! A place of the local web page: the path `hyper web open [<place>]` opens
//! the browser at, and the one rule for what a place is.
//!
//! The client forms a place from what a person typed ([`WebPlace::admit`])
//! and sends it to the service as the `place` argument of
//! `command.web.open`; the service decodes that argument strictly
//! (`TryFrom<&str>`) before it mints a handoff, so both ends hold one
//! spelling of the form and neither keeps a copy (the place seam, 27
//! November 2026: integration keeps this rule, hypervibe-service the wire).
//!
//! # The form
//!
//! A place is one path of segments joined by `/`. A segment is
//! `^[A-Za-z0-9][A-Za-z0-9._~-]*$`, the page's own grammar for a place
//! segment. A place of one segment ends with its one trailing slash (`h/`);
//! a place of several segments ends with none (`h/rk_1`). The whole place is
//! at most [`PLACE_MAX_BYTES`] bytes in that form.
//!
//! # What this module does not hold
//!
//! Which places the page has. The page's shell declares them as one table of
//! patterns, and the service checks a place against that table; the client
//! never needs it. A {slot} of a pattern takes one segment of this form
//! ([`place_segment`]). This module holds no path on a disk, no origin and no
//! I/O.

use serde::{Deserialize, Serialize};

/// The most bytes a place holds, in the form that is sent and opened.
pub const PLACE_MAX_BYTES: usize = 256;

/// The code of the service's refusal of a place outside this form. The
/// client refuses such a place itself and never sends one.
pub const PLACE_MALFORMED: &str = "place_malformed";
/// The code of the service's refusal of a place in form that is none of the
/// places the page declares.
pub const PLACE_NOT_SERVED: &str = "place_not_served";
/// The code of the service's refusal of a place the page declares whose
/// module the page being served does not carry.
pub const PLACE_NOT_YET_SERVED: &str = "place_not_yet_served";

/// A place of the local web page, in its one form (see the module
/// documentation).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WebPlace(String);

/// Why text is not a place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebPlaceInvalid {
    /// More than [`PLACE_MAX_BYTES`] bytes.
    TooLong,
    /// A segment that is empty or outside the segment grammar.
    Segment,
    /// A place of several segments that ends with `/`.
    TrailingSlash,
    /// A place of one segment without its one trailing slash. Only the
    /// strict decode answers this; [`WebPlace::admit`] adds the slash.
    NotNormal,
}

impl WebPlaceInvalid {
    /// The refusal's code.
    pub fn code(self) -> &'static str {
        match self {
            WebPlaceInvalid::TooLong => "too_long",
            WebPlaceInvalid::Segment => "segment",
            WebPlaceInvalid::TrailingSlash => "trailing_slash",
            WebPlaceInvalid::NotNormal => "not_normal",
        }
    }
}

impl std::fmt::Display for WebPlaceInvalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let words = match self {
            WebPlaceInvalid::TooLong => "a place is at most 256 bytes",
            WebPlaceInvalid::Segment => {
                "a place is segments of letters, digits and . _ ~ -, each starting with a letter or digit, joined by /"
            }
            WebPlaceInvalid::TrailingSlash => "only a place of one segment ends with /",
            WebPlaceInvalid::NotNormal => "a place of one segment ends with /",
        };
        f.write_str(words)
    }
}

impl std::error::Error for WebPlaceInvalid {}

impl WebPlace {
    /// The place `given` names, as a person typed it: a place of one segment
    /// is given its one trailing slash, with or without one typed. The client
    /// calls this on the command line's argument.
    pub fn admit(given: &str) -> Result<Self, WebPlaceInvalid> {
        // The one slash a single segment gains is the only growth, so a
        // longer text is refused before it is split.
        if given.len() > PLACE_MAX_BYTES + 1 {
            return Err(WebPlaceInvalid::TooLong);
        }
        let (path, slash) = match given.strip_suffix('/') {
            Some(path) => (path, true),
            None => (given, false),
        };
        let segments: Vec<&str> = path.split('/').collect();
        if !segments.iter().all(|segment| place_segment(segment)) {
            return Err(WebPlaceInvalid::Segment);
        }
        let place = match (segments.len(), slash) {
            (1, _) => format!("{path}/"),
            (_, false) => path.to_owned(),
            (_, true) => return Err(WebPlaceInvalid::TrailingSlash),
        };
        if place.len() > PLACE_MAX_BYTES {
            return Err(WebPlaceInvalid::TooLong);
        }
        Ok(WebPlace(place))
    }

    /// The place's text, in its one form.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The place's text, owned.
    pub fn into_string(self) -> String {
        self.0
    }

    /// The place's first segment: the area of the page it names.
    pub fn area(&self) -> &str {
        self.0.split('/').next().unwrap_or_default()
    }
}

/// Whether `segment` is one segment of a place:
/// `^[A-Za-z0-9][A-Za-z0-9._~-]*$`, the form the page's shell declares beside
/// its table of places.
pub fn place_segment(segment: &str) -> bool {
    let mut bytes = segment.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
}

impl TryFrom<&str> for WebPlace {
    type Error = WebPlaceInvalid;

    /// The strict decode: `text` must be a place in its one form already, so
    /// a document or a request never carries a form a reader would change.
    fn try_from(text: &str) -> Result<Self, Self::Error> {
        let place = WebPlace::admit(text)?;
        if place.0 != text {
            return Err(WebPlaceInvalid::NotNormal);
        }
        Ok(place)
    }
}

impl TryFrom<String> for WebPlace {
    type Error = WebPlaceInvalid;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        WebPlace::try_from(text.as_str())
    }
}

impl From<WebPlace> for String {
    fn from(place: WebPlace) -> Self {
        place.0
    }
}

impl std::fmt::Display for WebPlace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admitted(given: &str) -> Result<String, WebPlaceInvalid> {
        WebPlace::admit(given).map(WebPlace::into_string)
    }

    fn decoded(text: &str) -> Result<String, WebPlaceInvalid> {
        WebPlace::try_from(text).map(WebPlace::into_string)
    }

    #[test]
    fn a_typed_place_takes_its_one_form_and_a_single_segment_gains_its_slash() {
        let at_bound = format!("w/{}", "b".repeat(PLACE_MAX_BYTES - 2));
        let cases = [
            ("w", "w/"),
            ("w/", "w/"),
            ("work", "work/"),
            ("h/s-1", "h/s-1"),
            ("w/ws_1/lane.2~x", "w/ws_1/lane.2~x"),
            (at_bound.as_str(), at_bound.as_str()),
        ];
        let observed: Vec<_> = cases.iter().map(|(given, _)| admitted(given)).collect();
        let wanted: Vec<_> = cases
            .iter()
            .map(|(_, want)| Ok((*want).to_owned()))
            .collect();
        println!("OBSERVED {observed:?}");
        assert_eq!(at_bound.len(), PLACE_MAX_BYTES);
        assert_eq!(observed, wanted);
        assert_eq!(WebPlace::admit("h/rk_1").unwrap().area(), "h");
        assert_eq!(WebPlace::admit("work").unwrap().area(), "work");
    }

    #[test]
    fn text_outside_the_form_is_refused_by_what_is_wrong_with_it() {
        let long = format!("w/{}", "a".repeat(PLACE_MAX_BYTES - 1));
        let one_long = "a".repeat(PLACE_MAX_BYTES);
        let cases = [
            ("", WebPlaceInvalid::Segment),
            ("/", WebPlaceInvalid::Segment),
            ("/w", WebPlaceInvalid::Segment),
            ("w//x", WebPlaceInvalid::Segment),
            ("../x", WebPlaceInvalid::Segment),
            ("w/..", WebPlaceInvalid::Segment),
            (".hidden", WebPlaceInvalid::Segment),
            ("-w", WebPlaceInvalid::Segment),
            ("w/%2e", WebPlaceInvalid::Segment),
            ("a b", WebPlaceInvalid::Segment),
            ("w/x?y", WebPlaceInvalid::Segment),
            ("w#x", WebPlaceInvalid::Segment),
            ("w\\x", WebPlaceInvalid::Segment),
            ("\u{e9}", WebPlaceInvalid::Segment),
            ("work/view/all/", WebPlaceInvalid::TrailingSlash),
            ("w/x/", WebPlaceInvalid::TrailingSlash),
            (long.as_str(), WebPlaceInvalid::TooLong),
            // One segment at the bound is one byte over it with its slash.
            (one_long.as_str(), WebPlaceInvalid::TooLong),
        ];
        let observed: Vec<_> = cases.iter().map(|(given, _)| admitted(given)).collect();
        let wanted: Vec<Result<String, WebPlaceInvalid>> =
            cases.iter().map(|(_, refusal)| Err(*refusal)).collect();
        println!("OBSERVED {observed:?}");
        assert_eq!(long.len(), PLACE_MAX_BYTES + 1);
        assert_eq!(observed, wanted);
    }

    #[test]
    fn the_strict_decode_takes_only_the_one_form() {
        assert_eq!(decoded("h/"), Ok("h/".to_owned()));
        assert_eq!(decoded("h/rk_1"), Ok("h/rk_1".to_owned()));
        assert_eq!(decoded("h"), Err(WebPlaceInvalid::NotNormal));
        assert_eq!(decoded("h/rk_1/"), Err(WebPlaceInvalid::TrailingSlash));
        assert_eq!(decoded("../x"), Err(WebPlaceInvalid::Segment));
        let through_serde: Result<WebPlace, _> = serde_json::from_str("\"work/view/all\"");
        assert_eq!(
            through_serde.map(WebPlace::into_string).ok(),
            Some("work/view/all".to_owned())
        );
        assert!(serde_json::from_str::<WebPlace>("\"work\"").is_err());
        assert_eq!(
            serde_json::to_string(&WebPlace::admit("work").unwrap()).unwrap(),
            "\"work/\""
        );
    }

    #[test]
    fn every_refusal_has_its_own_code_and_sentence() {
        let all = [
            WebPlaceInvalid::TooLong,
            WebPlaceInvalid::Segment,
            WebPlaceInvalid::TrailingSlash,
            WebPlaceInvalid::NotNormal,
        ];
        let codes: Vec<_> = all.iter().map(|refusal| refusal.code()).collect();
        assert_eq!(
            codes,
            ["too_long", "segment", "trailing_slash", "not_normal"]
        );
        let mut sentences: Vec<String> = all.iter().map(ToString::to_string).collect();
        sentences.sort();
        sentences.dedup();
        assert_eq!(sentences.len(), all.len());
    }
}
