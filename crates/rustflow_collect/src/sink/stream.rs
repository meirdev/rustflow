use std::io::{self, ErrorKind, Write};

use prometheus_client::metrics::counter::Counter;

use crate::encoder::Encoder;
use crate::fields::Value;

/// Flows are not written one by one; this bounds how often the kernel is
/// called.
const BUFFER_BYTES: usize = 256 * 1024;

/// Encoded flows on their way to a file or a pipe.
///
/// What a failed write leaves is kept, and written first by the next one,
/// so that the output continues where it stopped. A gap in it could make
/// the rest unreadable: Parquet and Arrow point at bytes by their position,
/// and protobuf messages follow each other by their length.
pub struct Stream {
    encoder: Box<dyn Encoder>,
    /// Encoded and not written yet.
    buffer: Vec<u8>,
    out: Box<dyn Write + Send>,
    /// Counts the bytes written.
    bytes: Counter,
    finished: bool,
}

impl Stream {
    /// `buffer` is what `encoder` starts the output with.
    pub fn new(
        encoder: Box<dyn Encoder>,
        buffer: Vec<u8>,
        out: impl Write + Send + 'static,
        bytes: Counter,
    ) -> Self {
        Self {
            encoder,
            buffer,
            out: Box::new(out),
            bytes,
            finished: false,
        }
    }

    /// Writes the buffer once it is full. While that fails nothing more is
    /// to be encoded, so that memory stays bounded.
    pub fn make_room(&mut self) -> io::Result<()> {
        if self.buffer.len() >= BUFFER_BYTES {
            self.write_buffer()?;
        }
        Ok(())
    }

    /// Encodes a flow: `row` holds its values, at the `index` of each column.
    pub fn write(&mut self, row: &[Option<Value<'_>>]) {
        self.encoder.encode(row, &mut self.buffer);
    }

    /// Takes what is encoded already.
    pub fn write_raw(&mut self, encoded: &[u8]) {
        self.buffer.extend_from_slice(encoded);
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.encoder.flush(&mut self.buffer);
        self.write_buffer()?;
        self.out.flush()
    }

    /// Ends the format, as with the Parquet footer.
    pub fn finish(&mut self) -> io::Result<()> {
        self.finished = true;
        self.encoder.finish(&mut self.buffer);
        self.write_buffer()?;
        self.out.flush()
    }

    fn write_buffer(&mut self) -> io::Result<()> {
        let mut written = 0;
        let result = loop {
            if written == self.buffer.len() {
                break Ok(());
            }
            match self.out.write(&self.buffer[written..]) {
                Ok(0) => break Err(ErrorKind::WriteZero.into()),
                Ok(n) => written += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => break Err(e),
            }
        };
        self.bytes.inc_by(written as u64);
        self.buffer.drain(..written);
        if self.buffer.is_empty() {
            // A Parquet row group can take a hundred times the usual.
            self.buffer.shrink_to(2 * BUFFER_BYTES);
        }
        result
    }
}

/// A panic on the encoder thread still leaves a readable file.
impl Drop for Stream {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.finish();
        }
    }
}
