//! OpenTelemetry export: traces, metrics and logs over OTLP/HTTP (docs/telemetry.md).
//!
//! Off by default. Off, [`init`] sets up exactly the stderr logging the server always had and nothing here
//! creates a span or records a metric. On, three things are added beside that stderr output, which stays as it
//! was:
//!
//! * traces: a server span per HTTP request, continuing a caller's W3C `traceparent`, with the key store and
//!   bucket calls it makes as child spans. Those spans use the target [`TARGET`], which the stderr output never
//!   shows, so turning export on does not change what is printed.
//! * logs: every `tracing` event that stderr would print is also sent as an OTel log record, carrying the trace
//!   and span id of the request it happened in.
//! * metrics: `http.server.request.duration`, `pvlt.engine.operations` and `pvlt.sealed`.
//!
//! What is never exported: a value, a key, a share, a token, a request or response body, a raw path or a
//! query string. Span and metric attributes are fixed names chosen here (the matched route template, never the
//! path), and log records carry only what the existing log lines already print.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method};
use axum::middleware::Next;
use axum::response::Response;
use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Histogram, ObservableGauge};
use opentelemetry::propagation::{Extractor, Injector, TextMapPropagator};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig as _;
use opentelemetry_sdk::logs::SdkLoggerProvider;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::filter::{EnvFilter, LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry};

use crate::config::TelemetryConfig;

/// The `tracing` target of every span made for export. The stderr output filters it out, so these spans never
/// change what is printed; only the OTel trace layer sees them.
pub const TARGET: &str = "pvlt_otel";

/// The instrumentation scope name.
const SCOPE: &str = "pvlt-server";

/// Crates the exporter itself uses to send. Their events must not become log records, or every export would
/// log something that is then exported. `opentelemetry` covers `opentelemetry_sdk`, `opentelemetry-otlp` and
/// the rest, since a target matches by prefix; `hyper` covers `hyper_util`.
const EXPORT_TRANSPORT: &[&str] = &["opentelemetry", "hyper", "reqwest", "h2", "tonic"];

/// `http.server.request.duration` buckets, in seconds (the OpenTelemetry semantic conventions' defaults).
const DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0,
];

static ENABLED: AtomicBool = AtomicBool::new(false);

/// Whether export is on. Everything in this module that costs anything checks this first.
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// The providers, kept so they can be flushed and shut down when the server stops.
pub struct Telemetry {
    tracer_provider: SdkTracerProvider,
    meter_provider: SdkMeterProvider,
    logger_provider: SdkLoggerProvider,
}

impl Telemetry {
    /// Flushes whatever is buffered and stops the exporters. Call it outside the async runtime, after the
    /// server has stopped: the exporters use a blocking HTTP client.
    pub fn shutdown(self) {
        ENABLED.store(false, Ordering::Relaxed);
        // A collector that is down must not stop the server from exiting, and there is nowhere better to say
        // it failed than stderr.
        if let Err(e) = self.tracer_provider.shutdown() {
            eprintln!("telemetry: flushing traces failed: {e}");
        }
        if let Err(e) = self.meter_provider.shutdown() {
            eprintln!("telemetry: flushing metrics failed: {e}");
        }
        if let Err(e) = self.logger_provider.shutdown() {
            eprintln!("telemetry: flushing logs failed: {e}");
        }
    }
}

/// The filter the stderr output always had: `RUST_LOG`, or `info`.
fn stderr_filter() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))
}

/// Sets up logging, and with `config.enabled`, export. Off, the result is exactly the subscriber the server
/// had before telemetry existed. Must be called outside the async runtime (the OTLP exporters build a blocking
/// HTTP client).
pub fn init(config: &TelemetryConfig) -> Result<Option<Telemetry>, String> {
    if !config.enabled {
        // The export spans are filtered out here too: nothing else uses their target, so the output is what it
        // always was, and the spans cost nothing.
        tracing_subscriber::fmt()
            .with_env_filter(without_export_spans(stderr_filter()))
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .init();
        return Ok(None);
    }

    let resource = opentelemetry_sdk::Resource::builder()
        .with_service_name(config.service_name.clone())
        .build();

    let span_exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_endpoint(otlp_signal_url(&config.otlp_endpoint, "traces"))
        .build()
        .map_err(|e| format!("telemetry: building the OTLP span exporter: {e}"))?;
    let tracer_provider = SdkTracerProvider::builder()
        .with_batch_exporter(span_exporter)
        .with_resource(resource.clone())
        // A trace a caller started keeps the caller's decision; only new traces are sampled here.
        .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
            config.sample_ratio,
        ))))
        .build();
    let tracer = tracer_provider.tracer(SCOPE);

    let metric_exporter = opentelemetry_otlp::MetricExporter::builder()
        .with_http()
        .with_endpoint(otlp_signal_url(&config.otlp_endpoint, "metrics"))
        .build()
        .map_err(|e| format!("telemetry: building the OTLP metric exporter: {e}"))?;
    let meter_provider = SdkMeterProvider::builder()
        .with_periodic_exporter(metric_exporter)
        .with_resource(resource.clone())
        .build();

    let log_exporter = opentelemetry_otlp::LogExporter::builder()
        .with_http()
        .with_endpoint(otlp_signal_url(&config.otlp_endpoint, "logs"))
        .build()
        .map_err(|e| format!("telemetry: building the OTLP log exporter: {e}"))?;
    let logger_provider = SdkLoggerProvider::builder()
        .with_batch_exporter(log_exporter)
        .with_resource(resource)
        .build();

    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
    opentelemetry::global::set_meter_provider(meter_provider.clone());

    // stderr: what it always printed, and never the export spans.
    let stderr = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_filter(without_export_spans(stderr_filter()));
    // Traces: only the spans made for export. The log bridge carries events, with their trace ids.
    let traces = tracing_opentelemetry::layer()
        .with_tracer(tracer)
        .with_filter(Targets::new().with_target(TARGET, LevelFilter::TRACE));
    // Logs: the same events stderr prints, minus the exporter's own transport.
    let mut log_filter = without_export_spans(stderr_filter());
    for target in EXPORT_TRANSPORT {
        log_filter = off(log_filter, target);
    }
    let logs =
        opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new(&logger_provider)
            .with_filter(log_filter);

    Registry::default()
        .with(stderr)
        .with(traces)
        .with(logs)
        .try_init()
        .map_err(|e| format!("telemetry: setting up logging: {e}"))?;
    ENABLED.store(true, Ordering::Relaxed);
    Ok(Some(Telemetry {
        tracer_provider,
        meter_provider,
        logger_provider,
    }))
}

/// Turns `target` off in `filter`. The targets are constants here, and a test checks they parse.
fn off(filter: EnvFilter, target: &str) -> EnvFilter {
    match format!("{target}={}", LevelFilter::OFF).parse() {
        Ok(directive) => filter.add_directive(directive),
        Err(_) => filter,
    }
}

fn without_export_spans(filter: EnvFilter) -> EnvFilter {
    off(filter, TARGET)
}

/// The OTLP/HTTP URL for one signal (`traces`, `metrics` or `logs`) under the configured base. The exporter uses
/// an endpoint given in code exactly as given, so without this every signal would go to the collector's root.
pub fn otlp_signal_url(base: &str, signal: &str) -> String {
    let base = base.trim_end_matches('/');
    let suffix = format!("/v1/{signal}");
    if base.ends_with(&suffix) {
        base.to_owned()
    } else {
        format!("{base}{suffix}")
    }
}

// --- Propagation --------------------------------------------------------------------------------------------

struct Headers<'a>(&'a HeaderMap);

impl Extractor for Headers<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(HeaderName::as_str).collect()
    }
}

struct HeadersMut<'a>(&'a mut HeaderMap);

impl Injector for HeadersMut<'_> {
    fn set(&mut self, key: &str, value: String) {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(key.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            self.0.insert(name, value);
        }
    }
}

/// The trace context a caller sent (`traceparent`, `tracestate`), read with `propagator`.
fn extract_with(propagator: &dyn TextMapPropagator, headers: &HeaderMap) -> opentelemetry::Context {
    propagator.extract(&Headers(headers))
}

/// Writes `cx` into `headers` with `propagator`.
fn inject_with(
    propagator: &dyn TextMapPropagator,
    cx: &opentelemetry::Context,
    headers: &mut HeaderMap,
) {
    propagator.inject_context(cx, &mut HeadersMut(headers));
}

/// Adds `traceparent` for the current span to an outbound request's headers, so the service called continues
/// this trace. Does nothing while export is off.
pub fn inject_current(headers: &mut HeaderMap) {
    if !enabled() {
        return;
    }
    let cx = tracing::Span::current().context();
    opentelemetry::global::get_text_map_propagator(|p| inject_with(p, &cx, headers));
}

/// The headers that carry the current trace to a service this one calls: `traceparent` (and `tracestate`), or
/// nothing while export is off. For `reqwest`: `.headers(trace_headers())`.
pub fn trace_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    inject_current(&mut headers);
    headers
}

// --- HTTP server spans and metrics ------------------------------------------------------------------------

/// Adds a server span and the request duration metric to every route of `router`. Returns it unchanged while
/// export is off.
pub fn instrument_router(router: axum::Router) -> axum::Router {
    if enabled() {
        router.layer(axum::middleware::from_fn(http_span))
    } else {
        router
    }
}

/// The method as the semantic conventions name it: one of the known ones, or `_OTHER`, so a client cannot add
/// a label value by inventing methods.
fn method_label(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        Method::PATCH => "PATCH",
        Method::CONNECT => "CONNECT",
        Method::TRACE => "TRACE",
        _ => "_OTHER",
    }
}

/// The route template the request matched (`/v2/facts/{id}`), never the path itself: a path can carry an id, and
/// ids would make every request its own metric series. Requests no route matched share one value.
fn route_label(request: &Request) -> String {
    request
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |p| p.as_str().to_owned())
}

async fn http_span(request: Request, next: Next) -> Response {
    let method = method_label(request.method());
    let route = route_label(&request);
    let span = tracing::info_span!(
        target: TARGET,
        "http.request",
        otel.name = %format_args!("{method} {route}"),
        otel.kind = "server",
        otel.status_code = tracing::field::Empty,
        http.request.method = method,
        http.route = %route,
        http.response.status_code = tracing::field::Empty,
    );
    let parent =
        opentelemetry::global::get_text_map_propagator(|p| extract_with(p, request.headers()));
    // A malformed or absent traceparent leaves an empty context, and the span starts a new trace.
    let _ = span.set_parent(parent);

    let start = Instant::now();
    let response = next.run(request).instrument(span.clone()).await;
    let status = response.status();
    span.record("http.response.status_code", status.as_u16());
    if status.is_server_error() {
        span.record("otel.status_code", "error");
    }
    instruments().request_duration.record(
        start.elapsed().as_secs_f64(),
        &[
            KeyValue::new("http.request.method", method),
            KeyValue::new("http.route", route),
            KeyValue::new("http.response.status_code", i64::from(status.as_u16())),
        ],
    );
    response
}

// --- Service metrics --------------------------------------------------------------------------------------

struct Instruments {
    request_duration: Histogram<f64>,
    engine_operations: Counter<u64>,
}

/// Made on first use, which is after [`init`] set the meter provider.
fn instruments() -> &'static Instruments {
    static INSTRUMENTS: OnceLock<Instruments> = OnceLock::new();
    INSTRUMENTS.get_or_init(|| {
        let meter = opentelemetry::global::meter(SCOPE);
        Instruments {
            request_duration: meter
                .f64_histogram("http.server.request.duration")
                .with_unit("s")
                .with_description("Duration of HTTP server requests")
                .with_boundaries(DURATION_BUCKETS.to_vec())
                .build(),
            engine_operations: meter
                .u64_counter("pvlt.engine.operations")
                .with_description(
                    "Engine operations (create, read, shreds, expiry, ...) by action and outcome",
                )
                .build(),
        }
    })
}

/// Counts one engine operation. `action` and `outcome` are the audit event's fixed names (`read`, `ok`,
/// `shredded`, ...), so the counter has a small, closed set of series.
pub fn engine_operation(action: &'static str, outcome: &'static str) {
    if !enabled() {
        return;
    }
    instruments().engine_operations.add(
        1,
        &[
            KeyValue::new("action", action),
            KeyValue::new("outcome", outcome),
        ],
    );
}

/// Reports `pvlt.sealed` (1 while sealed, 0 once unsealed) at every collection, from `is_sealed`. Keep the
/// returned gauge for as long as it should be reported. `None` while export is off.
pub fn sealed_gauge(
    is_sealed: impl Fn() -> bool + Send + Sync + 'static,
) -> Option<ObservableGauge<u64>> {
    if !enabled() {
        return None;
    }
    Some(
        opentelemetry::global::meter(SCOPE)
            .u64_observable_gauge("pvlt.sealed")
            .with_description("1 while the vault is sealed and cannot serve reads or writes")
            .with_callback(move |observer| observer.observe(u64::from(is_sealed()), &[]))
            .build(),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use opentelemetry::trace::{
        SpanContext, SpanId, TraceContextExt, TraceFlags, TraceId, TraceState,
    };

    #[test]
    fn the_signal_path_is_appended_once() {
        assert_eq!(
            otlp_signal_url("http://localhost:4318", "metrics"),
            "http://localhost:4318/v1/metrics"
        );
        assert_eq!(
            otlp_signal_url("http://c:4318/", "traces"),
            "http://c:4318/v1/traces"
        );
        assert_eq!(
            otlp_signal_url("http://c:4318/v1/logs", "logs"),
            "http://c:4318/v1/logs"
        );
    }

    #[test]
    fn a_callers_traceparent_is_continued() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "traceparent",
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        let cx = extract_with(&TraceContextPropagator::new(), &headers);
        let remote = cx.span().span_context().clone();
        assert!(remote.is_valid() && remote.is_remote() && remote.is_sampled());
        assert_eq!(
            remote.trace_id(),
            TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736").unwrap()
        );
        assert_eq!(
            remote.span_id(),
            SpanId::from_hex("00f067aa0ba902b7").unwrap()
        );
    }

    #[test]
    fn a_malformed_or_missing_traceparent_starts_a_new_trace() {
        let propagator = TraceContextPropagator::new();
        let mut headers = HeaderMap::new();
        assert!(
            !extract_with(&propagator, &headers)
                .span()
                .span_context()
                .is_valid()
        );
        headers.insert(
            "traceparent",
            HeaderValue::from_static("00-zz-not-a-trace-01"),
        );
        assert!(
            !extract_with(&propagator, &headers)
                .span()
                .span_context()
                .is_valid()
        );
    }

    #[test]
    fn an_outbound_request_carries_the_current_trace() {
        let span = SpanContext::new(
            TraceId::from_hex("0af7651916cd43dd8448eb211c80319c").unwrap(),
            SpanId::from_hex("b7ad6b7169203331").unwrap(),
            TraceFlags::SAMPLED,
            false,
            TraceState::default(),
        );
        let cx = opentelemetry::Context::new().with_remote_span_context(span);
        let mut headers = HeaderMap::new();
        inject_with(&TraceContextPropagator::new(), &cx, &mut headers);
        assert_eq!(
            headers.get("traceparent").unwrap(),
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
        );
    }

    #[tracing::instrument(target = "pvlt_otel", name = "pg.fact_for_read", skip_all)]
    async fn a_store_call() {}

    #[tokio::test(flavor = "current_thread")]
    async fn a_request_span_continues_the_callers_trace_and_holds_its_store_calls() {
        use opentelemetry_sdk::trace::InMemorySpanExporter;
        use tower::ServiceExt as _;

        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let subscriber = Registry::default().with(
            tracing_opentelemetry::layer()
                .with_tracer(provider.tracer("test"))
                .with_filter(Targets::new().with_target(TARGET, LevelFilter::TRACE)),
        );
        let _guard = tracing::subscriber::set_default(subscriber);
        opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
        ENABLED.store(true, Ordering::Relaxed);

        let router = instrument_router(axum::Router::new().route(
            "/v2/facts/{id}",
            axum::routing::get(|| async {
                a_store_call().await;
                "ok"
            }),
        ));
        let request = axum::http::Request::get("/v2/facts/7d2c8f0e-0000-4000-8000-000000000001")
            .header(
                "traceparent",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            )
            .body(axum::body::Body::empty())
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), 200);

        provider.force_flush().unwrap();
        let spans = exporter.get_finished_spans().unwrap();
        let server = spans
            .iter()
            .find(|s| s.name == "GET /v2/facts/{id}")
            .expect("a server span named by method and route template");
        assert_eq!(
            server.span_context.trace_id(),
            TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736").unwrap()
        );
        assert_eq!(
            server.parent_span_id,
            SpanId::from_hex("00f067aa0ba902b7").unwrap()
        );
        assert_eq!(server.span_kind, opentelemetry::trace::SpanKind::Server);
        let attr = |key: &str| {
            server
                .attributes
                .iter()
                .find(|kv| kv.key.as_str() == key)
                .map(|kv| kv.value.to_string())
        };
        assert_eq!(attr("http.route").as_deref(), Some("/v2/facts/{id}"));
        assert_eq!(attr("http.request.method").as_deref(), Some("GET"));
        assert_eq!(attr("http.response.status_code").as_deref(), Some("200"));
        // The raw path, with its id, is nowhere on the span.
        assert!(
            !server
                .attributes
                .iter()
                .any(|kv| kv.value.to_string().contains("7d2c8f0e"))
        );
        let store = spans
            .iter()
            .find(|s| s.name == "pg.fact_for_read")
            .expect("the store call's span");
        assert_eq!(
            store.span_context.trace_id(),
            server.span_context.trace_id()
        );
        assert_eq!(store.parent_span_id, server.span_context.span_id());
    }

    #[test]
    fn labels_are_bounded() {
        assert_eq!(method_label(&Method::GET), "GET");
        assert_eq!(
            method_label(&Method::from_bytes(b"BREW").unwrap()),
            "_OTHER"
        );
        let unrouted = Request::new(axum::body::Body::empty());
        assert_eq!(route_label(&unrouted), "unmatched");
    }

    #[test]
    fn the_export_filters_parse() {
        // A directive that failed to parse would silently turn nothing off.
        for target in EXPORT_TRANSPORT.iter().chain([&TARGET]) {
            let directive: Result<tracing_subscriber::filter::Directive, _> =
                format!("{target}={}", LevelFilter::OFF).parse();
            assert_eq!(directive.unwrap().to_string(), format!("{target}=off"));
        }
    }
}
