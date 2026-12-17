# Auditd Aggregator Processor

**Status:** development · **Supported telemetry:** logs

Groups multi-record Linux auditd events (records sharing an `audit(TS:SEQ)` sequence number) into a single structured log record. Addresses [FIELD-2466](https://sumologic.atlassian.net/browse/FIELD-2466); design notes on the [Approach Analysis wiki](https://sumologic.atlassian.net/wiki/spaces/PM1/pages/3304226832).

Reassembly is delegated to [`go-libaudit/v2`](https://github.com/elastic/go-libaudit): `auparse` decodes each record into key-value fields (syscall-number → name resolution, hex decoding, SELinux context parsing), and `libaudit.Reassembler` groups records by sequence with built-in EOE detection, time-based eviction, max-in-flight capping, 32-bit sequence-wraparound handling, and lost-event tracking.

## Pipeline position

```
syslogreceiver   (or filelogreceiver tailing /var/log/audit/audit.log)
    → auditd_aggregator
    → exporter
```

Each incoming record's **body** must be a raw auditd line (`type=X msg=audit(TS:SERIAL): ...`), which is what `syslogreceiver` (after an operator moves `attributes.message` → `body`) and `filelogreceiver` produce by default.

Each record is parsed with `auparse` and pushed into a per-host Reassembler. A group is emitted when the terminating `EOE` record arrives (EOE itself is consumed, not included in the output — matching auditd / Auditbeat semantics), when `timeout` elapses, or when `max_in_flight` forces eviction.

## Emitted record shape

Standard OTel LogRecord fields:

- **`Timestamp`** — from the primary record's `audit(TS:SEQ)` header (kernel-stamped), not the input receiver's observation time.
- **`EventName`** — `auditd.<primary_record_type_lowercase>` (e.g. `auditd.syscall`, `auditd.user_login`).
- **`SeverityText`** / **`SeverityNumber`** — `INFO` / `9`.

Resource:

- **`host.name`** — the host that emitted the event. Preserved verbatim if already set upstream; synthesized from `host.id` or a `hostname` log attribute (syslog receiver output) when not.

Attributes (10 fixed fields, in deterministic insertion order):

| Key | Type | Source |
|---|---|---|
| `auditd.serial` | int64 | `msg=audit(TS:SEQ)` sequence |
| `auditd.syscall` | string | auparse-enriched name (e.g. `"execve"`) |
| `auditd.pid` | int64 | `pid=` on SYSCALL |
| `auditd.ppid` | int64 | `ppid=` on SYSCALL |
| `auditd.comm` | string | `comm=` |
| `auditd.exe` | string | `exe=` |
| `auditd.uid` | string | `uid=` (kept string to allow name resolution downstream) |
| `auditd.auid` | string | `auid=` |
| `auditd.success` | bool | derived from auparse's normalized `result` (`"success"` → `true`) |
| `auditd.key` | string | audit rule key via `msg.Tags()`; multi-key events also get `auditd.tags` as a string slice |

Non-SYSCALL groups (e.g. a standalone `USER_LOGIN`) get their attributes promoted from the first record; `auditd.syscall` / `auditd.success` may be absent when the primary record has no such field.

Body:

- **`auditd.records`** — ordered slice of per-record maps. Each entry is flat (no nested `fields` wrapper) with the raw auditd kv pairs in original left-to-right order, `type` forced first. Record entries carry **raw** (pre-enrichment) values so the original kernel data is preserved — e.g. the SYSCALL entry has `syscall: 59` (int) and `arch: "c000003e"` (string hex), while top-level attributes hold the enriched `auditd.syscall: "execve"`. Keys already promoted to top-level attributes are dropped from the primary record's entry to avoid duplication.

Records whose body does not parse as an auditd line pass through unchanged.

> **auparse normalization.** The raw `success=yes|no` becomes `result=success|fail`; the raw hex `arch=c000003e` becomes `arch=x86_64`; the raw numeric `syscall=59` becomes `syscall=execve`. Top-level `auditd.*` attributes reflect those normalized values; `auditd.records[i]` carries the raw values untouched.

## Per-host isolation

Audit sequence numbers are kernel-local — two hosts can both emit `audit(TS:42)` for completely unrelated events. The processor maintains one `libaudit.Reassembler` per originating host (keyed by whichever of `host.name` resource attribute, `host.id` resource attribute, or `hostname` log attribute resolves first), so same-serial-different-host events never collide. Idle host entries are evicted after `host_idle_timeout` with no activity; buffered events are drained through the normal callback path on eviction, so no data is dropped.

## Configuration

| Field                  | Type       | Default | Description |
|------------------------|------------|---------|-------------|
| `timeout`              | duration   | `2s`    | Max time to wait for additional records before flushing an incomplete group. |
| `max_in_flight`        | int        | `1000`  | Per-host cap on concurrent serial-number groups buffered. |
| `maintenance_interval` | duration   | `500ms` | Period between background checks (timeout eviction + idle-host eviction). Must be less than `timeout`. |
| `include_raw_messages` | bool       | `false` | If true, add a `message` field to each `auditd.records[i]` containing the reconstructed `type=X msg=audit(TS:SEQ): ...` line. Default off to keep the emitted shape compact. |
| `host_idle_timeout`    | duration   | `10m`   | Evict per-host Reassembler state after this long with no activity. Set to `0` to disable. |

Example:

```yaml
processors:
  auditd_aggregator:
    timeout: 2s
    max_in_flight: 1000
    maintenance_interval: 500ms
    include_raw_messages: false
    host_idle_timeout: 10m
```

Full pipeline with syslog ingestion and `_sourceHost` mapping (what Sumo displays as the host column):

```yaml
receivers:
  syslog:
    tcp:
      listen_address: "0.0.0.0:5514"
    protocol: rfc3164
    operators:
      - type: move
        from: attributes.message
        to: body    # auditd_aggregator reads the raw line from body

processors:
  auditd_aggregator: {}
  resource:
    attributes:
      - action: insert
        key: _sourcehost
        from_attribute: host.name

exporters:
  otlphttp:
    endpoint: ${env:SUMO_URL}

service:
  pipelines:
    logs:
      receivers: [syslog]
      processors: [auditd_aggregator, resource]
      exporters: [otlphttp]
```
