mod args;
mod duration;
mod enrich;
mod extra_field;
mod field;
mod ie_mapping;
mod metrics;
mod schema;
mod sink;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use std::{io, thread};

use anyhow::{Context, Result, bail};
pub use args::CollectArgs;
use args::{FlowType, Input, InputOptions};
use enrich::config::DEFAULT_DEBOUNCE;
use enrich::table::reload::{ReloadDriver, ReloadEvent, ReloadGuard, ReloadPolicy};
use enrich::{EnrichmentEngine, parse_enrich_arg};
use field::Field;
use jiff::Timestamp;
use log::{error, info, warn};
use prometheus_client::metrics::counter::Counter;
use rustflow_core::common_flow::ExtraFields;
use rustflow_core::information_element::Registry;
use rustflow_core::reader::{
    NetflowProcessor, PcapSource, Processor, ReadError, Recv, SflowProcessor, Source, UdpSource,
};
use rustflow_detect::{Detection, DetectionGone, Probe, Reloader, Rules};
use schema::Schema;
use serde::Serialize;
use sink::OutputFormat;
use sink::pipeline::{CHUNK_FLUSH_TIMEOUT, EncoderGone, Pipeline, Producer};

/// Ends every input on its next read, so the pipeline can drain:
/// requested on Ctrl-C or SIGTERM, or when the output is gone.
#[derive(Clone, Default)]
struct Shutdown(Arc<AtomicBool>);

impl Shutdown {
    /// Returns whether shutdown had already been requested.
    fn request(&self) -> bool {
        self.0.swap(true, Ordering::SeqCst)
    }

    fn requested(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Requests shutdown if its thread panics, so that the process ends with an
/// error rather than run on without one of its inputs.
struct StopOnPanic<'a>(&'a Shutdown);

impl Drop for StopOnPanic<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.request();
        }
    }
}

/// One input's datagrams.
struct Feed {
    flow_type: FlowType,
    options: InputOptions,
    source: Box<dyn Source + Send>,
    /// A capture file cannot be read past an error; a socket can.
    ends_on_error: bool,
}

/// What every ingest thread decodes with.
#[derive(Clone)]
struct Decoding {
    format: OutputFormat,
    registry: Registry,
    template_timeout: Duration,
    extra_fields: ExtraFields,
}

fn ingest(
    feed: &mut Feed,
    decoding: &Decoding,
    metrics: Arc<metrics::Metrics>,
    output: Producer,
    probe: Option<Probe>,
    shutdown: &Shutdown,
) {
    let _stop = StopOnPanic(shutdown);

    let result = match feed.flow_type {
        FlowType::Netflow => {
            let mut processor = NetflowProcessor::new(decoding.registry.clone())
                .with_template_ttl(decoding.template_timeout)
                .with_extra_fields(decoding.extra_fields.clone())
                .with_per_port(feed.options.per_port);
            collect(
                feed,
                &mut processor,
                decoding.format,
                metrics,
                output,
                probe,
                shutdown,
            )
        }
        FlowType::Sflow => collect(
            feed,
            &mut SflowProcessor::default().with_per_port(feed.options.per_port),
            decoding.format,
            metrics,
            output,
            probe,
            shutdown,
        ),
    };
    // Without the encoder nothing more is written, and without detection
    // no alert is raised; stop the other sources too.
    if let Err(Downstream) = result {
        shutdown.request();
    }
}

/// A thread the ingest threads feed is gone.
struct Downstream;

impl From<EncoderGone> for Downstream {
    fn from(_: EncoderGone) -> Self {
        Self
    }
}

impl From<DetectionGone> for Downstream {
    fn from(_: DetectionGone) -> Self {
        Self
    }
}

fn collect<P: Processor>(
    feed: &mut Feed,
    processor: &mut P,
    format: OutputFormat,
    metrics: Arc<metrics::Metrics>,
    mut output: Producer,
    mut probe: Option<Probe>,
    shutdown: &Shutdown,
) -> Result<(), Downstream>
where
    P::Packet: Serialize,
{
    let mut exporters = metrics::ExporterMetrics::new(metrics, feed.flow_type.name());

    let mut failing = false;

    while !shutdown.requested() {
        let received = feed.source.recv();
        if failing && received.is_ok() {
            info!("Receiving recovered");
            failing = false;
        }
        let datagram = match received {
            Ok(Recv::Datagram(datagram)) => Some(datagram),
            Ok(Recv::Timeout) => None,
            Ok(Recv::End) => break,
            Err(e) => {
                if !failing {
                    error!("Failed to receive: {e}");
                    failing = true;
                }
                if feed.ends_on_error {
                    break;
                }
                // Unlike a timeout, an error returns at once; without a
                // pause, one that lasts would keep a core busy.
                thread::sleep(CHUNK_FLUSH_TIMEOUT);
                None
            }
        };
        let Some(datagram) = datagram else {
            if let Some(probe) = &mut probe {
                probe.idle(Timestamp::now())?;
            }
            output.flush()?;
            continue;
        };
        let from = canonical(datagram.from);
        let src = from.ip();
        let payload = datagram.payload;
        let received_ns = i64::try_from(datagram.received.as_nanosecond()).unwrap_or(i64::MAX);
        exporters.heard_from(src, received_ns);

        let processed = match format {
            OutputFormat::Raw => match processor.parse(from, payload, datagram.now) {
                Ok(packet) => {
                    let sequence = processor.sequence(from, &packet, datagram.now);
                    let summary = P::summary(&packet).with_sequence(sequence);
                    output.push_raw(&packet, summary.flows)?;
                    Ok(summary)
                }
                Err(error) => Err(error),
            },
            OutputFormat::Common => {
                let mut observed = Ok(());
                let processed = output.push(|flows| {
                    let start = flows.len();
                    let processed =
                        processor.process(from, payload, datagram.received, datagram.now, flows);
                    if let Some(probe) = &mut probe {
                        observed = probe.observe(datagram.received, &flows[start..]);
                    }
                    processed
                })?;
                observed?;
                processed
            }
        };

        match processed {
            Ok(summary) => exporters.record_packet(src, payload.len(), &summary),
            Err(ReadError::Parse { flow_type, .. }) => {
                exporters.record_parse_error(src, flow_type.name(), payload.len());
            }
            Err(_) => exporters.record_unknown_version(src, payload.len()),
        }
    }
    Ok(())
}

/// An IPv4 exporter heard on a dual-stack socket comes as an IPv4-mapped
/// IPv6 address; it is the same exporter as when heard over IPv4.
fn canonical(from: SocketAddr) -> SocketAddr {
    SocketAddr::new(from.ip().to_canonical(), from.port())
}

fn open(input: &Input, recv_buffer: usize) -> Result<Feed> {
    match *input {
        Input::Pcap {
            flow_type,
            ref path,
            options,
        } => {
            let source = PcapSource::open(path)
                .with_context(|| format!("Failed to open pcap file {}", path.display()))?;
            Ok(Feed {
                flow_type,
                options,
                source: Box::new(source),
                ends_on_error: true,
            })
        }
        Input::Listen {
            flow_type,
            addr,
            options,
        } => {
            let source = UdpSource::bind(addr)
                .and_then(|source| source.with_read_timeout(Some(CHUNK_FLUSH_TIMEOUT)))
                .and_then(|source| source.with_recv_buffer_size(recv_buffer))
                .with_context(|| format!("Failed to bind to {addr}"))?;
            let granted = source.recv_buffer_size().unwrap_or(0);
            if granted < recv_buffer {
                warn!(
                    "Receive buffer limited to {granted} bytes by the system; raise its limit (net.core.rmem_max on Linux) to get {recv_buffer}"
                );
            }
            info!(
                "Listening for {} data on {} (receive buffer {} bytes)",
                flow_type.name(),
                source.socket().local_addr()?,
                granted
            );
            Ok(Feed {
                flow_type,
                options,
                source: Box::new(source),
                ends_on_error: false,
            })
        }
    }
}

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

/// Loads the tables of the `--enrich` arguments. Their lookup keys are the
/// flow's fields and `extra`, the extra fields.
fn load_enrichment(
    args: &[String],
    extra: &[Field],
    metrics: &metrics::Metrics,
) -> Result<EnrichmentEngine> {
    let mut engine = EnrichmentEngine::new(metrics.enrichment.clone());
    for arg in args {
        let config =
            parse_enrich_arg(arg, extra).with_context(|| format!("Invalid --enrich '{arg}'"))?;
        let source = config.source.source().display().to_string();
        let count = engine
            .add(config)
            .with_context(|| format!("Failed to load enrichment from {source}"))?;
        info!("Loaded {count} rows from {source}");
    }
    Ok(engine)
}

/// Request shutdown on Ctrl-C or SIGTERM so the pipeline can drain and
/// finalize output, including Parquet footers. A second signal forces exit.
fn install_shutdown_handler(shutdown: Shutdown) {
    if let Err(e) = ctrlc::set_handler(move || {
        if shutdown.request() {
            warn!("Forced exit");
            std::process::exit(1);
        }
        info!("Shutting down, draining output");
    }) {
        error!("Failed to install the shutdown handler: {e}");
    }
}

pub fn run(cli: CollectArgs) -> Result<()> {
    let sink_config = cli.sink_config()?;
    let metrics = Arc::new(metrics::Metrics::new());
    let shutdown = Shutdown::default();

    let registry = load_ie_registry(cli.ie_mapping.as_deref())?;
    let extra_fields = cli
        .extra_fields
        .iter()
        .map(|arg| arg.resolve(&registry))
        .collect::<Result<Vec<_>>>()?;
    let mut fields: Vec<_> = extra_fields
        .iter()
        .map(|extra| extra.field.clone())
        .collect();
    let extra_kinds: Vec<_> = fields.iter().map(|field| field.kind).collect();
    let enrichment = load_enrichment(&cli.enrich, &fields, &metrics)?;
    // The order of a flow's added values: see `encoder_loop`.
    fields.extend_from_slice(enrichment.output_fields());
    let mut schema = Schema::new(&fields)?;
    if !cli.fields.is_empty() {
        schema = schema.select(&cli.fields)?;
    }
    if sink_config.serialization == sink::Serialization::Protobuf {
        for line in schema.proto_lines() {
            info!("Add to CommonFlow in rustflow.proto: {line}");
        }
    }

    // Everything that can fail opens before the sink, which creates its
    // first output file right away.
    let feeds = cli
        .input
        .iter()
        .map(|input| open(input, cli.recv_buffer))
        .collect::<Result<Vec<_>>>()?;
    if cli
        .input
        .iter()
        .any(|input| matches!(input, Input::Listen { .. }))
    {
        // Detached; it serves until the process exits.
        metrics::start_metrics_server(Arc::clone(&metrics), cli.metrics_host, cli.metrics_port)
            .context("Failed to start the metrics server")?;
    }

    let detection = cli.detect.as_deref().map(load_rules).transpose()?;
    let detection = detection
        .map(|rules| Detection::spawn(rules, cli.alert_exec.as_ref()))
        .transpose()?;
    let rules_watch = match (&cli.detect, &detection) {
        (Some(path), Some(detection)) => {
            metrics.detect.attach(detection.stats());
            let failures = metrics.detect.reload_failures.clone();
            Some(watch_rules(path, detection.reloader(), failures)?)
        }
        _ => None,
    };

    let sink = sink::build(&sink_config, schema, &metrics.output)?;
    let output = Pipeline::spawn(sink, extra_kinds, enrichment, metrics.output.clone())
        .context("Failed to start the encoder thread")?;
    let decoding = Decoding {
        format: cli.format,
        registry,
        template_timeout: cli.template_timeout,
        extra_fields: ExtraFields::new(extra_fields.iter().map(|field| field.id)),
    };

    install_shutdown_handler(shutdown.clone());

    let threads: Vec<_> = feeds
        .into_iter()
        .enumerate()
        .map(|(index, mut feed)| {
            let decoding = decoding.clone();
            let metrics = Arc::clone(&metrics);
            let producer = output.producer();
            let probe = detection.as_ref().map(Detection::probe);
            let shutdown = shutdown.clone();
            thread::Builder::new()
                .name(format!("ingest-{index}"))
                .spawn(move || ingest(&mut feed, &decoding, metrics, producer, probe, &shutdown))
        })
        .collect::<io::Result<_>>()
        .context("Failed to start an ingest thread")?;
    let mut panicked = false;
    for thread in threads {
        panicked |= thread.join().is_err();
    }

    output.drain().context("Failed to finalize output")?;
    if let Some(detection) = detection {
        // The watcher holds a reloader, which keeps detection running.
        drop(rules_watch);
        detection.finish().context("Failed to finish detection")?;
    }
    if panicked {
        bail!("An ingest thread panicked");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::Ipv4Addr;
    use std::time::Instant;

    use rustflow_core::reader::Datagram;

    use super::*;

    type Step = Box<dyn FnMut() -> io::Result<Recv<'static>> + Send>;

    /// Takes one step per receive, then ends.
    struct Script(VecDeque<Step>);

    impl Source for Script {
        fn recv(&mut self) -> io::Result<Recv<'_>> {
            match self.0.pop_front() {
                Some(mut step) => step(),
                None => Ok(Recv::End),
            }
        }
    }

    fn fail() -> Step {
        Box::new(|| Err(io::Error::other("broken socket")))
    }

    /// A NetFlow v5 packet of one flow.
    fn datagram() -> Step {
        let mut payload = [0; 72];
        payload[1] = 5;
        payload[3] = 1;
        let payload: &'static [u8] = Vec::leak(payload.to_vec());
        Box::new(move || {
            Ok(Recv::Datagram(Datagram {
                payload,
                from: SocketAddr::from((Ipv4Addr::LOCALHOST, 2055)),
                received: Timestamp::now(),
                now: Instant::now(),
            }))
        })
    }

    /// Ingests a socket that takes `steps`; whether ingest panicked.
    fn run_ingest(
        steps: impl IntoIterator<Item = Step>,
        metrics: &Arc<metrics::Metrics>,
        shutdown: &Shutdown,
    ) -> bool {
        let sink = sink::RotatingSink::open(
            sink::Serialization::Discard,
            sink::Destination::Null,
            Schema::new(&[]).unwrap(),
            metrics.output.clone(),
        )
        .unwrap();
        let enrichment = EnrichmentEngine::new(metrics.enrichment.clone());
        let output = Pipeline::spawn(sink, vec![], enrichment, metrics.output.clone()).unwrap();
        let mut feed = Feed {
            flow_type: FlowType::Netflow,
            options: InputOptions::default(),
            source: Box::new(Script(steps.into_iter().collect())),
            ends_on_error: false,
        };
        let decoding = Decoding {
            format: OutputFormat::Common,
            registry: Registry::iana(),
            template_timeout: Duration::from_secs(60),
            extra_fields: ExtraFields::default(),
        };
        let producer = output.producer();
        let panicked = thread::scope(|scope| {
            let metrics = Arc::clone(metrics);
            scope
                .spawn(|| ingest(&mut feed, &decoding, metrics, producer, None, shutdown))
                .join()
                .is_err()
        });
        output.drain().unwrap();
        panicked
    }

    #[test]
    fn a_panic_in_one_input_stops_them_all() {
        let shutdown = Shutdown::default();
        let step: Step = Box::new(|| -> io::Result<Recv<'static>> { panic!("a bug in a parser") });
        assert!(run_ingest([step], &Arc::default(), &shutdown));
        assert!(shutdown.requested());
    }

    #[test]
    fn an_input_that_ends_leaves_the_others_running() {
        let shutdown = Shutdown::default();
        assert!(!run_ingest([], &Arc::default(), &shutdown));
        assert!(!shutdown.requested());
    }

    #[test]
    fn a_failing_socket_is_retried_with_pauses() {
        let started = Instant::now();
        run_ingest([fail(), fail()], &Arc::default(), &Shutdown::default());
        assert!(started.elapsed() >= 2 * CHUNK_FLUSH_TIMEOUT);
    }

    #[test]
    fn a_failing_socket_does_not_hold_flows_back() {
        let metrics = Arc::new(metrics::Metrics::new());
        let flows = metrics.output.flows.clone();
        let written = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&written);
        let check: Step = Box::new(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            while flows.get() == 0 && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            seen.store(flows.get() == 1, Ordering::Relaxed);
            Ok(Recv::End)
        });
        run_ingest([datagram(), fail(), check], &metrics, &Shutdown::default());
        assert!(written.load(Ordering::Relaxed));
    }
}
