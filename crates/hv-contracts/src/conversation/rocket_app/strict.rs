//! A strict, path-tracking view of a serde deserializer.
//!
//! The typed decode of a frame runs through [`Strict`], which wraps the JSON
//! deserializer at every depth. It does two things serde_json alone does not.
//!
//! 1. It records the JSON pointer of the innermost value that failed, so a
//!    decode error names where it happened. A failing map key records the
//!    containing object and the key.
//! 2. It refuses the alternative shapes serde accepts but the exported
//!    schemas refuse: a struct written as an array, and an enum tag written
//!    as an object (`{"variant": null}`) instead of a string. The decoder and
//!    the schema then accept the same documents.
//!
//! It never builds a dynamic JSON value: every value still decodes straight
//! into its typed form.
//!
//! One exception to the enum rule of point 2, until the Work documents take
//! adjacent tags at 1.1 (VIBE-3082). `ports::work::wire` names three members:
//! the `value` and the `error` of a Work reply and the `control` of
//! `work/control`. The enum such a member holds is read as a string, or as a
//! one-member object whose member is a variant that holds data; the content
//! goes on through this view. The name reaches that one enum. An enum nested
//! deeper, a value-free variant written as an object, a struct written as an
//! array, a duplicated member and an object with no member or more than one
//! stay refused.
//!
//! One limit: when an adjacently tagged object lists its `body` before its
//! tag, serde buffers the body and decodes it after reading the tag, outside
//! this view. Bounds, alphabets, required members and unknown members are
//! still enforced there, but an error inside such a body names the tagged
//! object rather than the member, and a struct written as an array is not
//! refused inside it. Every encoder in this crate writes the tag first.
//!
//! A second limit, of the same kind: an object that carries its tag as one of
//! its own members (`#[serde(tag = "kind")]` with no `content`; the Work
//! documents' states and kinds, and the hop documents inside
//! `work/execution_claim` and `work/execution_report`) is always buffered by
//! serde and decoded after the tag is read, outside this view. Bounds,
//! alphabets, required members and unknown members are still enforced there;
//! an error inside names the tagged object, and the enum and array rules of
//! point 2 do not reach inside it.

use std::cell::RefCell;
use std::fmt;

use serde::de::{
    self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, Unexpected,
    VariantAccess, Visitor,
};

use crate::ports::work::wire::OBJECT_ENUM;

/// Where a value sits in the document, as a linked list on the stack.
pub(crate) enum Chain<'a> {
    /// The document itself.
    Root,
    /// A member of an object.
    Key { parent: &'a Chain<'a>, key: &'a str },
    /// An element of an array.
    Index { parent: &'a Chain<'a>, index: usize },
}

impl Chain<'_> {
    /// The RFC 6901 JSON pointer of this position (`""` for the root).
    fn pointer(&self) -> String {
        let mut segments = Vec::new();
        let mut here = self;
        loop {
            match here {
                Chain::Root => break,
                Chain::Key { parent, key } => {
                    segments.push(key.replace('~', "~0").replace('/', "~1"));
                    here = parent;
                }
                Chain::Index { parent, index } => {
                    segments.push(index.to_string());
                    here = parent;
                }
            }
        }
        segments
            .iter()
            .rev()
            .fold(String::new(), |mut pointer, segment| {
                pointer.push('/');
                pointer.push_str(segment);
                pointer
            })
    }
}

/// The innermost failure seen during one decode.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Failure {
    /// The pointer of the failing value, or of the object whose key failed.
    pub(crate) pointer: String,
    /// The failing key, when a key failed.
    pub(crate) key: Option<String>,
}

/// Collects the innermost failure. Errors travel outwards, so the first
/// position recorded is the innermost one, and later ones are ignored.
#[derive(Default)]
pub(crate) struct Track {
    failure: RefCell<Option<Failure>>,
}

impl Track {
    fn record(&self, chain: &Chain<'_>, key: Option<String>) {
        let mut slot = self.failure.borrow_mut();
        if slot.is_none() {
            *slot = Some(Failure {
                pointer: chain.pointer(),
                key,
            });
        }
    }

    /// The recorded failure, if any.
    pub(crate) fn take(&self) -> Option<Failure> {
        self.failure.borrow_mut().take()
    }
}

/// The strict deserializer of one value at `chain`.
pub(crate) struct Strict<'a, D> {
    de: D,
    chain: &'a Chain<'a>,
    track: &'a Track,
    /// Whether this value was named [`OBJECT_ENUM`]: its own enum may be a
    /// one-member object. Never set for a value nested inside it.
    object_enum: bool,
}

impl<'a, D> Strict<'a, D> {
    /// The strict view of `de` at `chain`.
    pub(crate) fn new(de: D, chain: &'a Chain<'a>, track: &'a Track) -> Self {
        Strict {
            de,
            chain,
            track,
            object_enum: false,
        }
    }
}

/// How a wrapped visitor treats arrays.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// Arrays pass through (lists, and values read with `deserialize_any`).
    Any,
    /// The target is a struct: an array is refused.
    Object,
}

macro_rules! forward_deserialize {
    ($($method:ident),* $(,)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
                let (chain, track) = (self.chain, self.track);
                self.de
                    .$method(Wrap::new(visitor, chain, track, Shape::Any))
                    .inspect_err(|_| track.record(chain, None))
            }
        )*
    };
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Strict<'_, D> {
    type Error = D::Error;

    forward_deserialize!(
        deserialize_any,
        deserialize_bool,
        deserialize_i8,
        deserialize_i16,
        deserialize_i32,
        deserialize_i64,
        deserialize_i128,
        deserialize_u8,
        deserialize_u16,
        deserialize_u32,
        deserialize_u64,
        deserialize_u128,
        deserialize_f32,
        deserialize_f64,
        deserialize_char,
        deserialize_str,
        deserialize_string,
        deserialize_bytes,
        deserialize_byte_buf,
        deserialize_option,
        deserialize_unit,
        deserialize_seq,
        deserialize_map,
        deserialize_identifier,
        deserialize_ignored_any,
    );

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let (chain, track) = (self.chain, self.track);
        self.de
            .deserialize_unit_struct(name, Wrap::new(visitor, chain, track, Shape::Any))
            .inspect_err(|_| track.record(chain, None))
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let (chain, track) = (self.chain, self.track);
        let read = if name == OBJECT_ENUM {
            // A named member of the Work documents: the value itself is read
            // by this view, with its own enum allowed the object form.
            let named = Strict {
                de: self.de,
                chain,
                track,
                object_enum: true,
            };
            visitor.visit_newtype_struct(named)
        } else {
            let wrapped = Wrap::new(visitor, chain, track, Shape::Any);
            self.de.deserialize_newtype_struct(name, wrapped)
        };
        read.inspect_err(|_| track.record(chain, None))
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let (chain, track) = (self.chain, self.track);
        self.de
            .deserialize_tuple(len, Wrap::new(visitor, chain, track, Shape::Any))
            .inspect_err(|_| track.record(chain, None))
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let (chain, track) = (self.chain, self.track);
        self.de
            .deserialize_tuple_struct(name, len, Wrap::new(visitor, chain, track, Shape::Any))
            .inspect_err(|_| track.record(chain, None))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let (chain, track) = (self.chain, self.track);
        self.de
            .deserialize_struct(
                name,
                fields,
                Wrap::new(visitor, chain, track, Shape::Object),
            )
            .inspect_err(|_| track.record(chain, None))
    }

    /// An enum on this wire is always a string: a unit variant or an
    /// adjacent tag. It is read with `deserialize_str`, so the object form
    /// serde would also accept is refused as a type error. The one exception
    /// is the enum of a value named [`OBJECT_ENUM`], read by [`StrOrObject`].
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let (chain, track) = (self.chain, self.track);
        let read = if self.object_enum {
            let either = StrOrObject {
                visitor,
                chain,
                track,
            };
            self.de.deserialize_any(either)
        } else {
            self.de.deserialize_str(EnumFromStr { visitor })
        };
        read.inspect_err(|_| track.record(chain, None))
    }

    fn is_human_readable(&self) -> bool {
        self.de.is_human_readable()
    }
}

/// Reads an enum from its string spelling only.
struct EnumFromStr<V> {
    visitor: V,
}

impl<'de, V: Visitor<'de>> Visitor<'de> for EnumFromStr<V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.visitor.expecting(f)
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<V::Value, E> {
        self.visitor
            .visit_enum(de::value::StrDeserializer::<'_, E>::new(value))
    }
}

/// What an enum written as an object must hold: one member, its variant.
const NO_MEMBER: &str = "an enum written as an object holds one member and this one holds none";
const SECOND_MEMBER: &str = "an enum written as an object holds one member and this one holds more";
/// A variant without data keeps its one spelling on this wire.
const VALUE_FREE: &str = "a variant without data is written as a string";

/// Reads the enum of a value named [`OBJECT_ENUM`]: its string spelling, or
/// a one-member object whose member is a variant that holds data.
struct StrOrObject<'a, V> {
    visitor: V,
    chain: &'a Chain<'a>,
    track: &'a Track,
}

impl<'de, V: Visitor<'de>> Visitor<'de> for StrOrObject<'_, V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.visitor.expecting(f)
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<V::Value, E> {
        self.visitor
            .visit_enum(de::value::StrDeserializer::<'_, E>::new(value))
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<V::Value, A::Error> {
        self.visitor.visit_enum(ObjectEnum {
            map,
            chain: self.chain,
            track: self.track,
        })
    }
}

/// The object form of an enum: the one member's name is the variant.
struct ObjectEnum<'a, A> {
    map: A,
    chain: &'a Chain<'a>,
    track: &'a Track,
}

impl<'de, 'a, A: MapAccess<'de>> EnumAccess<'de> for ObjectEnum<'a, A> {
    type Error = A::Error;
    type Variant = ObjectVariant<'a, A>;

    fn variant_seed<S: DeserializeSeed<'de>>(
        mut self,
        seed: S,
    ) -> Result<(S::Value, Self::Variant), A::Error> {
        let mut name = None;
        let named = self.map.next_key_seed(KeySeed {
            seed,
            key: &mut name,
        })?;
        let variant = match named {
            Some(variant) => variant,
            None => return Err(de::Error::custom(NO_MEMBER)),
        };
        let content = ObjectVariant {
            map: self.map,
            chain: self.chain,
            track: self.track,
            name: name.unwrap_or_default(),
        };
        Ok((variant, content))
    }
}

/// The one member's value, read through the strict view at the variant's
/// place; the object must end after it.
struct ObjectVariant<'a, A> {
    map: A,
    chain: &'a Chain<'a>,
    track: &'a Track,
    name: String,
}

impl<A> ObjectVariant<'_, A> {
    fn content<'de, S>(mut self, seed: S) -> Result<S::Value, A::Error>
    where
        A: MapAccess<'de>,
        S: DeserializeSeed<'de>,
    {
        let chain = Chain::Key {
            parent: self.chain,
            key: &self.name,
        };
        let value = self.map.next_value_seed(Seed {
            seed,
            chain: &chain,
            track: self.track,
        })?;
        match self.map.next_key::<String>()? {
            None => Ok(value),
            Some(_) => Err(de::Error::custom(SECOND_MEMBER)),
        }
    }
}

impl<'de, A: MapAccess<'de>> VariantAccess<'de> for ObjectVariant<'_, A> {
    type Error = A::Error;

    fn unit_variant(self) -> Result<(), A::Error> {
        Err(de::Error::custom(VALUE_FREE))
    }

    fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<S::Value, A::Error> {
        self.content(seed)
    }

    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, A::Error> {
        self.content(TupleContent { len, visitor })
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, A::Error> {
        self.content(StructContent { fields, visitor })
    }
}

/// Reads a tuple variant's content as the tuple it is.
struct TupleContent<V> {
    len: usize,
    visitor: V,
}

impl<'de, V: Visitor<'de>> DeserializeSeed<'de> for TupleContent<V> {
    type Value = V::Value;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<V::Value, D::Error> {
        de.deserialize_tuple(self.len, self.visitor)
    }
}

/// Reads a struct variant's content as the struct it is.
struct StructContent<V> {
    fields: &'static [&'static str],
    visitor: V,
}

impl<'de, V: Visitor<'de>> DeserializeSeed<'de> for StructContent<V> {
    type Value = V::Value;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<V::Value, D::Error> {
        de.deserialize_struct("", self.fields, self.visitor)
    }
}

/// A visitor that wraps every nested deserializer, sequence and map in the
/// strict view.
struct Wrap<'a, V> {
    visitor: V,
    chain: &'a Chain<'a>,
    track: &'a Track,
    shape: Shape,
}

impl<'a, V> Wrap<'a, V> {
    fn new(visitor: V, chain: &'a Chain<'a>, track: &'a Track, shape: Shape) -> Self {
        Wrap {
            visitor,
            chain,
            track,
            shape,
        }
    }
}

macro_rules! forward_visit {
    ($($method:ident($ty:ty)),* $(,)?) => {
        $(
            fn $method<E: de::Error>(self, value: $ty) -> Result<V::Value, E> {
                self.visitor.$method(value)
            }
        )*
    };
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Wrap<'_, V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.visitor.expecting(f)
    }

    forward_visit!(
        visit_bool(bool),
        visit_i8(i8),
        visit_i16(i16),
        visit_i32(i32),
        visit_i64(i64),
        visit_i128(i128),
        visit_u8(u8),
        visit_u16(u16),
        visit_u32(u32),
        visit_u64(u64),
        visit_u128(u128),
        visit_f32(f32),
        visit_f64(f64),
        visit_char(char),
        visit_str(&str),
        visit_borrowed_str(&'de str),
        visit_string(String),
        visit_bytes(&[u8]),
        visit_borrowed_bytes(&'de [u8]),
        visit_byte_buf(Vec<u8>),
    );

    fn visit_none<E: de::Error>(self) -> Result<V::Value, E> {
        self.visitor.visit_none()
    }

    fn visit_unit<E: de::Error>(self) -> Result<V::Value, E> {
        self.visitor.visit_unit()
    }

    fn visit_some<D2: Deserializer<'de>>(self, de: D2) -> Result<V::Value, D2::Error> {
        self.visitor
            .visit_some(Strict::new(de, self.chain, self.track))
    }

    fn visit_newtype_struct<D2: Deserializer<'de>>(self, de: D2) -> Result<V::Value, D2::Error> {
        self.visitor
            .visit_newtype_struct(Strict::new(de, self.chain, self.track))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<V::Value, A::Error> {
        if self.shape == Shape::Object {
            return Err(de::Error::invalid_type(Unexpected::Seq, &self));
        }
        self.visitor.visit_seq(Seq {
            seq,
            chain: self.chain,
            track: self.track,
            index: 0,
        })
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<V::Value, A::Error> {
        self.visitor.visit_map(Map {
            map,
            chain: self.chain,
            track: self.track,
            key: None,
        })
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<V::Value, A::Error> {
        self.visitor.visit_enum(data)
    }
}

/// A seed that decodes one element or member in the strict view at `chain`.
struct Seed<'a, S> {
    seed: S,
    chain: &'a Chain<'a>,
    track: &'a Track,
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Seed<'_, S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<S::Value, D::Error> {
        let (chain, track) = (self.chain, self.track);
        self.seed
            .deserialize(Strict::new(de, chain, track))
            .inspect_err(|_| track.record(chain, None))
    }
}

struct Seq<'a, A> {
    seq: A,
    chain: &'a Chain<'a>,
    track: &'a Track,
    index: usize,
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Seq<'_, A> {
    type Error = A::Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, A::Error> {
        let chain = Chain::Index {
            parent: self.chain,
            index: self.index,
        };
        self.index += 1;
        self.seq.next_element_seed(Seed {
            seed,
            chain: &chain,
            track: self.track,
        })
    }

    fn size_hint(&self) -> Option<usize> {
        self.seq.size_hint()
    }
}

struct Map<'a, A> {
    map: A,
    chain: &'a Chain<'a>,
    track: &'a Track,
    key: Option<String>,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Map<'_, A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        self.key = None;
        let result = self.map.next_key_seed(KeySeed {
            seed,
            key: &mut self.key,
        });
        if result.is_err() {
            self.track.record(self.chain, self.key.clone());
        }
        result
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, A::Error> {
        let key = self.key.take().unwrap_or_default();
        let chain = Chain::Key {
            parent: self.chain,
            key: &key,
        };
        self.map.next_value_seed(Seed {
            seed,
            chain: &chain,
            track: self.track,
        })
    }

    fn size_hint(&self) -> Option<usize> {
        self.map.size_hint()
    }
}

/// A seed that remembers the text of the key it decodes.
struct KeySeed<'k, S> {
    seed: S,
    key: &'k mut Option<String>,
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for KeySeed<'_, S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<S::Value, D::Error> {
        self.seed.deserialize(KeyDeserializer { de, key: self.key })
    }
}

/// A key deserializer: every request becomes `deserialize_any`, which for a
/// JSON object key is always a string.
struct KeyDeserializer<'k, D> {
    de: D,
    key: &'k mut Option<String>,
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for KeyDeserializer<'_, D> {
    type Error = D::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
        self.de.deserialize_any(KeyVisitor {
            visitor,
            key: self.key,
        })
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

/// Captures a key's text, then hands it to the real key visitor.
struct KeyVisitor<'k, V> {
    visitor: V,
    key: &'k mut Option<String>,
}

impl<'de, V: Visitor<'de>> Visitor<'de> for KeyVisitor<'_, V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.visitor.expecting(f)
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<V::Value, E> {
        *self.key = Some(value.to_owned());
        self.visitor.visit_str(value)
    }

    fn visit_borrowed_str<E: de::Error>(self, value: &'de str) -> Result<V::Value, E> {
        *self.key = Some(value.to_owned());
        self.visitor.visit_borrowed_str(value)
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<V::Value, E> {
        *self.key = Some(value.clone());
        self.visitor.visit_string(value)
    }
}
