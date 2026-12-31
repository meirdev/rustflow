use super::Encoder;
use crate::field::Value;

/// Writes nothing: the load-testing baseline, and the encoder of an output
/// whose bytes come encoded already.
pub struct Discard;

impl Encoder for Discard {
    fn encode(&mut self, _: &[Option<Value<'_>>], _: &mut Vec<u8>) {}
}
