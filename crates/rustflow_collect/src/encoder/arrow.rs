use arrow_ipc::writer::StreamWriter;
use rustflow_core::common_flow::CommonFlow;

use super::columns::{BATCH_ROWS, Columns};
use super::{Encoder, IN_MEMORY, move_written};
use crate::field::Value;
use crate::schema::Schema;

/// Apache Arrow IPC streaming format. A record batch goes out on every
/// pipeline flush and whenever `BATCH_ROWS` accumulate, so a reader on
/// stdout sees flows as they arrive.
pub struct ArrowIpc {
    writer: StreamWriter<Vec<u8>>,
    columns: Columns,
}

impl ArrowIpc {
    pub fn start(schema: &Schema, out: &mut Vec<u8>) -> Self {
        let columns = Columns::new(schema);
        let mut writer = StreamWriter::try_new(Vec::new(), columns.schema()).expect(IN_MEMORY);
        move_written(writer.get_mut(), out);
        Self { writer, columns }
    }
}

impl Encoder for ArrowIpc {
    fn encode(&mut self, flow: &CommonFlow, added: &[Option<Value<'_>>], out: &mut Vec<u8>) {
        self.columns.append(flow, added);
        if self.columns.rows() >= BATCH_ROWS {
            self.flush(out);
        }
    }

    fn flush(&mut self, out: &mut Vec<u8>) {
        if let Some(batch) = self.columns.take_batch() {
            self.writer.write(&batch).expect(IN_MEMORY);
            move_written(self.writer.get_mut(), out);
        }
    }

    /// Ends with the end-of-stream marker.
    fn finish(&mut self, out: &mut Vec<u8>) {
        self.flush(out);
        self.writer.finish().expect(IN_MEMORY);
        move_written(self.writer.get_mut(), out);
    }
}
