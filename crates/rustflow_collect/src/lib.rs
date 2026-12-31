//! `rustflow collect`: an ingest thread for each input decodes its
//! datagrams, and one encoder thread enriches, encodes and writes the flows.
//! [`run`] puts them together.

mod args;
mod detection;
mod encoder;
mod enrich;
mod extra_field;
mod field;
mod flow_field;
mod ie_mapping;
mod ingest;
mod metrics;
mod pipeline;
mod reload;
mod schema;
mod shutdown;
mod sink;
mod text;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::{io, thread};

use anyhow::{Context, Result, bail};
pub use args::CollectArgs;
use args::{InputSource, OutputFormat};
use detection::Detection;
use encoder::Serialization;
use enrich::EnrichmentEngine;
use field::Field;
use ingest::{Decoding, Feed, Ingest};
use log::info;
use metrics::Metrics;
use pipeline::Pipeline;
use rustflow_core::common_flow::ExtraFields;
use schema::Schema;
use shutdown::Shutdown;
use sink::Sink;

/// Collects until the inputs end or `stop` is set, as on Ctrl-C or SIGTERM,
/// and then drains the pipeline and finalizes the output, including Parquet
/// footers.
pub fn run(args: CollectArgs, stop: Arc<AtomicBool>) -> Result<()> {
    args.check()?;
    let shutdown = Shutdown(stop);
    let metrics = Arc::<Metrics>::default();

    let registry = ie_mapping::load_registry(args.ie_mapping.as_deref())?;
    let (extra_ids, extra_fields) = (args.extra_fields.iter())
        .map(|arg| arg.resolve(&registry))
        .collect::<Result<(Vec<_>, Vec<_>)>>()?;
    let enrichment = match EnrichmentEngine::load(
        &args.enrich,
        &extra_fields,
        &metrics.enrichment,
        &shutdown.0,
    ) {
        // Loading takes as long as a command that prints a table, and is
        // given up on.
        _ if shutdown.requested() => return Ok(()),
        enrichment => enrichment?,
    };
    let schema = build_schema(&args, &extra_fields, enrichment.output_fields())?;

    // Everything that can fail opens before the sink, which creates its
    // first output file right away.
    let listens = (args.input.iter()).any(|input| matches!(input.source, InputSource::Listen(_)));
    let feeds = (args.input.iter().cloned())
        .map(|input| Feed::open(input, args.recv_buffer as usize))
        .collect::<Result<Vec<_>>>()?;
    if listens {
        // Detached; it serves until the process exits.
        metrics::start_metrics_server(Arc::clone(&metrics), args.metrics_host, args.metrics_port)
            .context("Failed to start the metrics server")?;
    }
    let detection = (args.detect.as_deref())
        .map(|rules| Detection::start(rules, args.alert_exec.as_ref(), &metrics.detect))
        .transpose()?;
    let sink = Sink::open(args.output(), args.serialization, schema, &metrics.output)?;
    let pipeline = Pipeline::spawn(sink, enrichment, metrics.output.flows.clone())
        .context("Failed to start the encoder thread")?;

    let decoding = Decoding {
        format: args.format,
        discard: args.serialization == Serialization::Discard,
        registry,
        template_timeout: args.template_timeout,
        extra_fields: ExtraFields::new(extra_ids),
    };
    let threads = (feeds.into_iter().enumerate())
        .map(|(index, feed)| {
            let ingest = Ingest {
                decoding: decoding.clone(),
                output: pipeline.producer(shutdown.clone()),
                probe: detection.as_ref().map(Detection::probe),
                metrics: Arc::clone(&metrics),
                shutdown: shutdown.clone(),
            };
            ingest.spawn(index, feed)
        })
        .collect::<io::Result<_>>()
        .context("Failed to start an ingest thread")?;
    let read = join(threads);

    // Reported once detection is finished, so that its last alerts go out.
    let written = pipeline.finish().context("Failed to write the output");
    if let Some(detection) = detection {
        detection.finish()?;
    }
    written?;
    read
}

/// What to write of a flow: its own fields and the added ones, or only those
/// that `--fields` selects.
fn build_schema(args: &CollectArgs, extra: &[Field], enriched: &[Field]) -> Result<Schema> {
    if args.format == OutputFormat::Raw {
        return Ok(Schema::default());
    }
    let mut schema = Schema::new(extra, enriched)?;
    if !args.fields.is_empty() {
        schema = schema.select(&args.fields)?;
    }
    if args.serialization == Serialization::Protobuf {
        for line in schema.proto_lines() {
            info!("Add to CommonFlow in rustflow.proto: {}", line?);
        }
    }
    Ok(schema)
}

/// Waits for the ingest threads to end. An error when one panicked, or
/// could not read its input to the end.
fn join(threads: Vec<thread::JoinHandle<io::Result<()>>>) -> Result<()> {
    let (mut panicked, mut unreadable) = (false, false);
    for thread in threads {
        match thread.join() {
            Ok(read) => unreadable |= read.is_err(),
            Err(_) => panicked = true,
        }
    }
    if panicked {
        bail!("An ingest thread panicked");
    }
    if unreadable {
        bail!("Not every input could be read to its end");
    }
    Ok(())
}
