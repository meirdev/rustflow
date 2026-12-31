use std::sync::Arc;

use arrow_schema::{DataType, Schema as ArrowSchema};
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, Encoding};
use parquet::file::properties::{EnabledStatistics, WriterProperties, WriterVersion};
use parquet::schema::types::ColumnPath;
use rustflow_core::common_flow::CommonFlow;

use super::columns::{BATCH_ROWS, Columns};
use super::{Encoder, IN_MEMORY, move_written};
use crate::field::Value;
use crate::schema::Schema;

/// Nearly every value is unique here, so a dictionary only costs time and
/// delta encoding compresses far better.
const HIGH_CARDINALITY: &[&str] = &[
    "time_received_ns",
    "time_flow_start_ns",
    "time_flow_end_ns",
    "sequence_num",
    "bytes",
    "packets",
    "fragment_id",
    "ipv6_flow_label",
    "src_port",
];

/// Snappy-compressed Apache Parquet. Rows accumulate in per-column
/// builders and go to the writer every `BATCH_ROWS`; it gives a row group
/// every million rows or so, and `finish` the footer, without which the
/// file is unreadable.
pub struct Parquet {
    writer: ArrowWriter<Vec<u8>>,
    columns: Columns,
}

/// Statistics only on the timestamp columns: readers prune row groups of
/// a time-ordered file by time range, never by port or counter.
fn writer_properties(schema: &ArrowSchema) -> WriterProperties {
    let mut props = WriterProperties::builder()
        .set_compression(Compression::SNAPPY)
        .set_writer_version(WriterVersion::PARQUET_2_0);
    for column in HIGH_CARDINALITY {
        props = props
            .set_column_dictionary_enabled(ColumnPath::from(*column), false)
            .set_column_encoding(ColumnPath::from(*column), Encoding::DELTA_BINARY_PACKED);
    }
    for field in schema.fields() {
        if !matches!(field.data_type(), DataType::Timestamp(..)) {
            props = props.set_column_statistics_enabled(
                ColumnPath::from(field.name().as_str()),
                EnabledStatistics::None,
            );
        }
    }
    props.build()
}

impl Parquet {
    pub fn new(schema: &Schema) -> Self {
        let columns = Columns::new(schema);
        let arrow_schema = Arc::clone(columns.schema());
        let props = writer_properties(&arrow_schema);
        let writer = ArrowWriter::try_new(Vec::new(), arrow_schema, Some(props)).expect(IN_MEMORY);
        Self { writer, columns }
    }

    fn write_batch(&mut self) {
        if let Some(batch) = self.columns.take_batch() {
            self.writer.write(&batch).expect(IN_MEMORY);
        }
    }
}

impl Encoder for Parquet {
    fn encode(&mut self, flow: &CommonFlow, added: &[Option<Value<'_>>], out: &mut Vec<u8>) {
        self.columns.append(flow, added);
        if self.columns.rows() >= BATCH_ROWS {
            self.write_batch();
            move_written(self.writer.inner_mut(), out);
        }
    }

    // No `flush`: it would end the row group, and small ones compress and
    // read badly.

    fn finish(&mut self, out: &mut Vec<u8>) {
        self.write_batch();
        self.writer.finish().expect(IN_MEMORY);
        move_written(self.writer.inner_mut(), out);
    }
}
