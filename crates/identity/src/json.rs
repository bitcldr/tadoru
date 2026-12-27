//! JSON of the provider, read into a tree that has no second reading.
//!
//! `serde_json` alone keeps the last of two members with one name, and another reader can keep the
//! first. So a repeated name is refused at every depth.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;

use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};

/// How deep the arrays and objects of a document can stand in each other. `serde_json` stops at
/// 128, so this bound is met first.
const DEPTH_MAX: usize = 32;

/// Why a text is not JSON that this crate reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JsonProblem {
    #[error("it is not JSON")]
    Syntax,
    #[error("an object has two members with the same name")]
    Repeated,
    #[error("it has more than 32 arrays and objects in each other")]
    TooDeep,
}

/// A JSON value. A number is exact where `serde_json` gives an `i64` or a `u64`, and else it is an
/// `f64`, also a whole number past both.
#[derive(Clone, PartialEq)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Integer(i128),
    Real(f64),
    Text(String),
    List(Vec<Json>),
    Object(Members),
}

/// The members of an object. No name is there twice.
pub(crate) type Members = BTreeMap<String, Json>;

impl Json {
    /// The one value that `text` holds.
    pub(crate) fn read(text: &[u8]) -> Result<Self, JsonProblem> {
        let fault = Cell::new(JsonProblem::Syntax);
        let mut reader = serde_json::Deserializer::from_slice(text);
        let read = Reader {
            room: DEPTH_MAX,
            fault: &fault,
        }
        .deserialize(&mut reader)
        .and_then(|value| reader.end().map(|()| value));
        read.map_err(|_| fault.get())
    }

    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn list(&self) -> Option<&[Self]> {
        match self {
            Self::List(items) => Some(items),
            _ => None,
        }
    }

    /// The items of a list of strings, or `None` where the value is no list or an item is no string.
    pub(crate) fn texts(&self) -> Option<Vec<&str>> {
        self.list()?.iter().map(Self::text).collect()
    }
}

/// Reads one value with `room` more levels under it. The reason of its own refusal goes to `fault`,
/// because the error of `serde_json` tells no reasons apart.
#[derive(Clone, Copy)]
struct Reader<'a> {
    room: usize,
    fault: &'a Cell<JsonProblem>,
}

impl Reader<'_> {
    fn refused<E: Error>(self, problem: JsonProblem) -> E {
        self.fault.set(problem);
        E::custom("refused")
    }

    /// The reader of what stands in an array or an object that this one reads.
    fn inner<E: Error>(self) -> Result<Self, E> {
        match self.room.checked_sub(1) {
            Some(room) => Ok(Self { room, ..self }),
            None => Err(self.refused(JsonProblem::TooDeep)),
        }
    }
}

impl<'de> DeserializeSeed<'de> for Reader<'_> {
    type Value = Json;

    fn deserialize<D: serde::Deserializer<'de>>(self, from: D) -> Result<Json, D::Error> {
        from.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Reader<'_> {
    type Value = Json;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Json, E> {
        Ok(Json::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Json, E> {
        Ok(Json::Integer(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Json, E> {
        Ok(Json::Integer(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Json, E> {
        Ok(Json::Real(value))
    }

    fn visit_str<E>(self, value: &str) -> Result<Json, E> {
        Ok(Json::Text(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Json, E> {
        Ok(Json::Text(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut from: A) -> Result<Json, A::Error> {
        let inner = self.inner()?;
        let mut items = Vec::new();
        while let Some(item) = from.next_element_seed(inner)? {
            items.push(item);
        }
        Ok(Json::List(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut from: A) -> Result<Json, A::Error> {
        let inner = self.inner()?;
        let mut members = Members::new();
        while let Some(name) = from.next_key::<String>()? {
            let value = from.next_value_seed(inner)?;
            if members.insert(name, value).is_some() {
                return Err(self.refused(JsonProblem::Repeated));
            }
        }
        Ok(Json::Object(members))
    }
}
