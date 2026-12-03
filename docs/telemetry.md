# Telemetry (OpenTelemetry)

When enabled, `pvlt serve` exports traces, metrics and logs over OTLP/HTTP to a collector (for example an OTel collector
that forwards metrics to VictoriaMetrics, logs to VictoriaLogs and traces to VictoriaTraces).
Off by default. Off, nothing is built or sent and stderr logging is exactly what it was. On, stderr is still
exactly what it was; the export is added beside it. Only `serve` exports: the one-shot commands (`init`,
`backup`, `import-opv`, ...) never do.

## What gets traced

```text
GET /v2/facts/{id}                server span, one per HTTP request; continues the caller's `traceparent`
  ├─ pg.fact_for_read             one span per key store call: db.system=postgresql, db.operation
  ├─ objects.get_path             one span per bucket call: pvlt.object_store.operation
  └─ kms.decrypt                  auto-unseal only: rpc.service=KMS
```

The server span has `http.request.method`, `http.route` (the matched template, such as `/v2/facts/{id}`, never
the path) and `http.response.status_code`, and is marked as an error on a 5xx. A request that carries a W3C
`traceparent` header joins the caller's trace, and the caller's sampling decision is kept, so a service that
calls the vault shows its own spans and the vault's in one trace.

Outbound calls: the vault's own calls go to S3 and AWS KMS through their SDKs' clients, which take no extra
headers, so they appear as child spans but carry no `traceparent` (AWS would not continue it anyway). The
`import-opv` requests carry one when telemetry is on, through `telemetry::trace_headers()`.

## What gets measured

| Instrument | Type | Attributes | Meaning |
|---|---|---|---|
| `http.server.request.duration` | histogram, seconds | `http.request.method`, `http.route`, `http.response.status_code` | every request, both listeners |
| `pvlt.engine.operations` | counter | `action` (`create`, `read`, `shred_fact`, `shred_subject`, `expire`, ...), `outcome` (`ok` or the error's name, such as `shredded`, `sealed`, `bad_token`) | every engine operation, the same events as the `audit` log lines |
| `pvlt.sealed` | gauge | none | 1 while sealed (after a restart, before an unseal), 0 once unsealed. Alert on it. |

Every attribute value comes from a fixed set chosen in the code, so the number of series stays small.

## What gets logged

Every event stderr prints (by `RUST_LOG`, default `info`) is also exported as an OTel log record, with the
trace id and span id of the request it happened in. Events from the exporter's own transport (`opentelemetry*`,
`hyper`, `reqwest`, `h2`, `tonic`) are not exported, so exporting cannot feed itself. No new log lines were
added.

## What is never exported

No value, key, unseal share, token, request or response body, query string or raw path is put in a span,
a metric or a new log line. Spans on key store, bucket and KMS calls record none of their arguments. Log
records carry exactly what the existing log lines print: see "Log lines to review" below.

## Settings

The vault takes its settings from the environment, so these are variables, not a config file section:

| Variable | Default | Meaning |
|---|---|---|
| `PVLT_TELEMETRY_ENABLED` | `false` | `true` turns export on |
| `PVLT_TELEMETRY_OTLP_ENDPOINT` | `OTEL_EXPORTER_OTLP_ENDPOINT`, else `http://localhost:4318` | the OTLP/HTTP base URL; `/v1/traces`, `/v1/metrics` and `/v1/logs` are appended |
| `PVLT_TELEMETRY_SERVICE_NAME` | `OTEL_SERVICE_NAME`, else `pvlt-server` | the `service.name` resource attribute |
| `PVLT_TELEMETRY_SAMPLE_RATIO` | `1.0` | the fraction of new traces kept, 0 to 1; metrics and logs are always complete |
| `OTEL_SDK_DISABLED` | | `true` turns export off whatever else is set |

A collector that needs a credential gets it from `OTEL_EXPORTER_OTLP_HEADERS` (for example
`Authorization=Bearer%20...`), which the exporter reads itself. It is a secret in the process environment, so
prefer a collector on the same host or private network that needs none.

Spans, metrics and logs are buffered and sent every few seconds, and flushed when the server stops on SIGTERM
or Ctrl-C. A collector that is down costs nothing but the lost telemetry; the server keeps serving.

## Log lines to review before export

These existing log lines will now leave the host. None prints a value, key, share or token, but check them
against what your collector stores and who can read it:

* `audit` (main.rs `LogAuditor`): `principal` is `issuer/caller` from the token, and a caller may be an
  end-user identifier; `fact_id` is a fact's UUID. The audit trail in Postgres is the durable record; this is a
  copy of it in the log store.
* `auto-unseal failed` (main.rs and kms.rs `keep_trying`): `detail` is the AWS SDK error's `Debug` text, which
  holds the raw response. For a refused call that is an error body, but if a successful `Decrypt` response ever
  failed to parse, its body would include the unseal key in base64. Consider dropping `detail` from that line
  or keeping it out of the export.
* `token refused` (v2.rs, debug level): only the kind of failure, never the token.
* Admin lines (`policy set`, `change approved`, `read approval requested`, `BREAK-GLASS ...`): admin names,
  fact UUIDs and approval ids.

## Local check

Run a collector that listens on 4318 (or Jaeger's all-in-one image, which accepts OTLP directly), set
`PVLT_TELEMETRY_ENABLED=true`, send a few requests with a `traceparent` header, stop the server, and look for
service `pvlt-server`.
