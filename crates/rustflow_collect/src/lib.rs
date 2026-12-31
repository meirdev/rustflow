mod args;
mod encoder;
mod enrich;
mod extra_field;
mod field;
mod flow_field;
mod ie_mapping;
mod ingest;
mod metrics;
mod pipeline;
mod schema;
mod sink;
mod text;

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, Result, bail};
pub use args::CollectArgs;
use args::InputSource;
use encoder::Serialization;
use enrich::config::DEFAULT_DEBOUNCE;
use enrich::table::reload::{ReloadDriver, ReloadEvent, ReloadGuard, ReloadPolicy};
use enrich::{EnrichmentEngine, parse_enrich_arg};
use field::Field;
use ingest::{Decoding, Feed, Ingest, Shutdown};
use log::{error, info};
use pipeline::Pipeline;
use prometheus_client::metrics::counter::Counter;
use rustflow_core::common_flow::ExtraFields;
use rustflow_core::information_element::Registry;
use rustflow_detect::{AlertCommand, Detection, Reloader, Rules};
use schema::Schema;
use sink::Sink;

fn load_ie_registry(path: Option<&Path>) -> Result<Registry> {
    let mut registry = Registry::iana();
    if let Some(path) = path {
        let count = ie_mapping::load(&mut registry, path)
            .with_context(|| format!("Failed to load IE mappings from {}", path.display()))?;
        info!(
            "Loaded {} custom IE definitions from {}",
            count,
            path.display()
        );
    }
    Ok(registry)
}

fn load_rules(path: &Path) -> Result<Rules> {
    let rules = Rules::load(path)
        .with_context(|| format!("Failed to load rules from {}", path.display()))?;
    info!(
        "Loaded {} rules from {}",
        rules.rules().len(),
        path.display()
    );
    if rules.unindexed() > 0 {
        info!(
            "{} rules have neither dst_addr nor src_addr, so every flow is tested against them",
            rules.unindexed()
        );
    }
    Ok(rules)
}

/// Reloads the `--detect` rules whenever their file changes. When the new
/// rules fail to load, the ones in use stay.
fn watch_rules(path: &Path, reloader: Reloader, failures: Counter) -> Result<ReloadGuard> {
    let policy = ReloadPolicy::Watch {
        debounce: DEFAULT_DEBOUNCE,
    };
    let driver = ReloadDriver::new(path, policy)
        .with_context(|| format!("Failed to watch {}", path.display()))?;
    let path = path.to_path_buf();
    let guard = driver.start("rules-reload", move |event| match event {
        ReloadEvent::Reload => match load_rules(&path) {
            Ok(rules) => reloader.reload(rules),
            Err(e) => {
                failures.inc();
                error!("{e:#}; keeping the rules in use");
            }
        },
        ReloadEvent::WatcherError(message) => {
            error!("Watcher error on {}: {message}", path.display());
        }
    })?;
    Ok(guard)
}

/// Detects with the rules at `path`, for as long as the guard is held
/// reloading them when they change.
fn start_detection(
    path: &Path,
    alert_exec: Option<&AlertCommand>,
    metrics: &metrics::Metrics,
) -> Result<(Detection, ReloadGuard)> {
    let detection = Detection::spawn(load_rules(path)?, alert_exec)?;
    metrics.detect.attach(detection.stats());
    let failures = metrics.detect.reload_failures.clone();
    let watch = watch_rules(path, detection.reloader(), failures)?;
    Ok((detection, watch))
}

/// Loads the tables of the `--enrich` arguments. Their lookup keys are the
/// flow's fields and `extra`, the extra fields. Setting `stop` gives up on a
/// command still running.
fn load_enrichment(
    args: &[String],
    extra: &[Field],
    metrics: &metrics::Metrics,
    stop: &AtomicBool,
) -> Result<EnrichmentEngine> {
    let mut engine = EnrichmentEngine::new(metrics.enrichment.clone());
    for arg in args {
        let config =
            parse_enrich_arg(arg, extra).with_context(|| format!("Invalid --enrich '{arg}'"))?;
        let source = config.source.source().display().to_string();
        let count = engine
            .add(config, stop)
            .with_context(|| format!("Failed to load enrichment from {source}"))?;
        info!("Loaded {count} rows from {source}");
    }
    Ok(engine)
}

/// What to write of a flow: its own fields and the added ones, or only the
/// `selected`. The extra fields come before the enrichment's, the order the
/// encoder puts a flow's added values in.
fn build_schema(extra: &[Field], enriched: &[Field], selected: &[String]) -> Result<Schema> {
    let schema = Schema::new(&[extra, enriched].concat())?;
    if selected.is_empty() {
        Ok(schema)
    } else {
        schema.select(selected)
    }
}

/// Collects until the inputs end or `stop` is set, as on Ctrl-C or SIGTERM,
/// and then drains the pipeline and finalizes the output, including Parquet
/// footers.
pub fn run(cli: CollectArgs, stop: Arc<AtomicBool>) -> Result<()> {
    cli.check()?;
    let metrics = Arc::<metrics::Metrics>::default();
    let shutdown = Shutdown(stop);

    let registry = load_ie_registry(cli.ie_mapping.as_deref())?;
    let extra_fields = cli
        .extra_fields
        .iter()
        .map(|arg| arg.resolve(&registry))
        .collect::<Result<Vec<_>>>()?;
    let extra: Vec<_> = extra_fields
        .iter()
        .map(|extra| extra.field.clone())
        .collect();
    let enrichment = load_enrichment(&cli.enrich, &extra, &metrics, &shutdown.0);
    if shutdown.requested() {
        return Ok(());
    }
    let enrichment = enrichment?;
    let schema = build_schema(&extra, enrichment.output_fields(), &cli.fields)?;
    if cli.serialization == Serialization::Protobuf {
        for line in schema.proto_lines() {
            info!("Add to CommonFlow in rustflow.proto: {}", line?);
        }
    }

    // Everything that can fail opens before the sink, which creates its
    // first output file right away.
    let feeds = cli
        .input
        .iter()
        .map(|input| Feed::open(input, cli.recv_buffer as usize))
        .collect::<Result<Vec<_>>>()?;
    if cli
        .input
        .iter()
        .any(|input| matches!(input.source, InputSource::Listen(_)))
    {
        // Detached; it serves until the process exits.
        metrics::start_metrics_server(Arc::clone(&metrics), cli.metrics_host, cli.metrics_port)
            .context("Failed to start the metrics server")?;
    }

    let detection = cli
        .detect
        .as_deref()
        .map(|path| start_detection(path, cli.alert_exec.as_ref(), &metrics))
        .transpose()?;

    let sink = Sink::open(cli.output(), cli.serialization, schema, &metrics.output)?;
    let extra_kinds = extra.iter().map(|field| field.kind).collect();
    let output = Pipeline::spawn(sink, extra_kinds, enrichment, metrics.output.flows.clone())
        .context("Failed to start the encoder thread")?;
    let decoding = Decoding {
        format: cli.format,
        registry,
        template_timeout: cli.template_timeout,
        extra_fields: ExtraFields::new(extra_fields.iter().map(|field| field.id)),
    };

    let threads: Vec<_> = feeds
        .into_iter()
        .enumerate()
        .map(|(index, feed)| {
            Ingest {
                feed,
                decoding: decoding.clone(),
                metrics: Arc::clone(&metrics),
                output: output.producer(),
                probe: detection.as_ref().map(|(detection, _)| detection.probe()),
                shutdown: shutdown.clone(),
            }
            .spawn(index)
        })
        .collect::<io::Result<_>>()
        .context("Failed to start an ingest thread")?;
    let (mut panicked, mut unreadable) = (false, false);
    for thread in threads {
        match thread.join() {
            Ok(read) => unreadable |= read.is_err(),
            Err(_) => panicked = true,
        }
    }

    // Reported once detection is finished, so that its last alerts go out.
    let written = output.drain().context("Failed to write the output");
    if let Some((detection, watch)) = detection {
        // The watcher holds a reloader, which keeps detection running.
        drop(watch);
        detection.finish().context("Failed to finish detection")?;
    }
    written?;
    if panicked {
        bail!("An ingest thread panicked");
    }
    if unreadable {
        bail!("Not every input could be read to its end");
    }
    Ok(())
}
