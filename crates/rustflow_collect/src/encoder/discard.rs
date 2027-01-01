use super::Encoder;
use crate::fields::Value;

/// Writes nothing: the load-testing baseline.
pub struct Discard;

impl Encoder for Discard {
    fn encode(&mut self, _: &[Option<Value<'_>>], _: &mut Vec<u8>) {}
}
