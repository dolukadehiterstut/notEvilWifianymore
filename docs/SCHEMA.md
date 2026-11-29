# Data schemas

## Alert JSON Lines schema `1.0`

The alert schema version remains `"1.0"` in Phase 2A, Phase 2B, Phase 4, and Phase 5. No alert fields were added, removed, or renamed, and key order is unchanged. Phase 2A populated two fields that already existed: `trust_score` and `evidence_ref`. Phase 2B stores those same fields in SQLite without changing this schema. Phase 4 embeds the same records in a dashboard snapshot, adding a `timestamp_iso` convenience field inside each embedded record; Phase 5 exports and forwards the same fields under local record format names.

### Schema and format index

| Artifact | Version / name | Notes |
|---|---|---|
| Alert JSON line | `1.0` | Canonical `Alert::to_json_line()` record |
| Baseline JSON | `1.0` | Learned access points |
| SQLite history | `1` | `history_meta` records `history_schema = 1` and `alert_schema = 1.0` |
| Dashboard snapshot | `1` | Embedded JSON in a self-contained local HTML file |
| Integration records | `jsonl`, `cef`, `leef`, `splunk` | Deterministic encodings of alert schema `1.0` fields |
| Local syslog framing | `<PRI>` + record | AF_UNIX `SOCK_DGRAM` only; local0 facility |
| Scenario manifest | `1` | Generated offline scenario artefacts |
| Validation suite manifest | `1` | Offline cases and golden alert files |
| Release checksum manifest | `SHA256SUMS.txt` | Sorted `<hash>  <filename>` lines |

Existing schema versions are not bumped by the dashboard or integrations.

Each JSON Lines record is one object terminated by a newline.

| Field | Type | Always present | Meaning |
|---|---|---:|---|
| `schema_version` | string | yes | Alert schema version, currently `"1.0"` |
| `id` | string | yes | Deterministic `newa-` + 16 hex character identifier derived from rule, BSSID, SSID, truncated timestamp, and dedup nonce |
| `rule` | string | yes | Rule ID such as `ET-001` or `DA-005` |
| `severity` | string | yes | `INFO`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`; may be overridden by a rules file |
| `confidence` | number | yes | Heuristic confidence from `0.0` to `1.0`; may be overridden by a rules file |
| `timestamp` | integer | yes | Milliseconds since Unix epoch |
| `channel` | integer | yes | Channel number derived from radiotap frequency |
| `band` | string | yes | `2.4`, `5`, `6`, or `unknown` |
| `bssid` | string | yes | Claimed or observed BSSID; infrastructure addresses remain readable |
| `ssid` | string | yes | Observed SSID; may be empty |
| `src` | string | yes | Address 2 from the frame; client MACs are salted pseudonyms by default |
| `dst` | string | yes | Address 1 from the frame; BSSIDs and group addresses readable, client MACs pseudonymized |
| `rssi_dbm` | integer | yes | Signal strength from radiotap, or `-128` when unavailable |
| `trust_score` | integer | yes | Explainable `0..100` score produced by `Pipeline`; `-1` only for alerts constructed outside `Pipeline` |
| `explanation` | string | yes | Human-readable reason with concrete observed values and appended trust factors |
| `evidence_ref` | string | yes | Evidence pcap filename when evidence is enabled and frames are available; otherwise empty |
| `recommended_action` | string | yes | Operator guidance |

### `src` and `dst` privacy rules

`make_frame_event()` leaves an address raw when it equals the frame's BSSID or is a group address. Other addresses are replaced with `client-` plus 16 hexadecimal digits derived from `pseudonymize_mac()` using the configured `client_salt`. Raw client MACs appear only when `--raw-macs`, `NEWA_RAW_MACS`, or `privacy.raw_macs: true` is set.

Consumers must not assume `src` or `dst` is a valid MAC address unless raw MAC mode was explicitly enabled.

### `trust_score` semantics

The score is local, passive, and explainable. Its factor breakdown is appended to `explanation` in this form:

```text
[trust baseline=8/30 fingerprint=0/20 security=8/15 clock=5/15 rssi=6/10 age=5/5 alerts=1/5 => 33]
```

Factor maxima sum to 100:

- baseline identity: 30
- IE fingerprint: 20
- security posture: 15
- TSF clock behaviour: 15
- RSSI range: 10
- observation age: 5
- alert history penalty: 5

A higher score means the observed AP is more consistent with the learned baseline and recent passive observations. It is not a probability of maliciousness and must not be used alone for automated blocking.

### `evidence_ref` semantics

Evidence is disabled by default, so `evidence_ref` is normally `""`. When enabled, `Pipeline` records original captured bytes in a bounded per-interface ring. If an emitted alert has an ID and the ring has frames matching the alert link type, `EvidenceRing` writes a pcap file and returns its filename:

```text
newa-<alert-id>-<sequence>.pcap
```

The filename is relative to `evidence.directory`. It is deterministic for a given alert ID and sequence within a process run. Old artefacts are removed according to `max_alerts` and `max_bytes`.

Evidence files contain raw captured bytes, including raw client addresses and possible data-payload bytes. No parser interprets those payloads and no credential decoding is performed.

### Example record

```json
{"schema_version":"1.0","id":"newa-889e5ce3c5f4c8f8","rule":"ET-007","severity":"MEDIUM","confidence":0.68,"timestamp":1200,"channel":1,"band":"2.4","bssid":"11:22:33:44:55:66","ssid":"Home","src":"11:22:33:44:55:66","dst":"ff:ff:ff:ff:ff:ff","rssi_dbm":-30,"trust_score":33,"explanation":"New BSSID 11:22:33:44:55:66 for SSID 'Home' is 30 dBm stronger than the strongest baseline AP (-60 dBm) [trust baseline=8/30 fingerprint=0/20 security=8/15 clock=5/15 rssi=6/10 age=5/5 alerts=1/5 => 33]","evidence_ref":"","recommended_action":"Locate the transmitter physically; strong unexpected APs can overlay a legitimate network."}
```

## SQLite history schema `1`

Phase 2B stores emitted alerts in a local SQLite database. The database layout version is independent of the alert JSON schema: `history_meta.history_schema = "1"` and `history_meta.alert_schema = "1.0"`. An unsupported `history_schema` value is rejected on open.

### `history_meta`

| Column | Type | Meaning |
|---|---|---|
| `key` | TEXT PRIMARY KEY | Metadata key |
| `value` | TEXT NOT NULL | Metadata value |

Seeded rows: `history_schema = 1`, `alert_schema = 1.0`.

### `alerts`

One row per emitted alert, keyed by alert ID. Every column maps directly to an existing alert field; no payload, capture, or credential column exists.

| Column | SQL type | Alert field |
|---|---|---|
| `id` | TEXT PRIMARY KEY | `id` |
| `timestamp_ms` | INTEGER | `timestamp` |
| `rule` | TEXT | `rule` |
| `severity` | TEXT | `severity` |
| `confidence` | REAL | `confidence` |
| `channel` | INTEGER | `channel` |
| `band` | TEXT | `band` |
| `bssid` | TEXT | `bssid` |
| `ssid` | TEXT | `ssid` |
| `src` | TEXT | `src` (pseudonymized unless raw MAC mode is enabled) |
| `dst` | TEXT | `dst` (pseudonymized unless raw MAC mode is enabled) |
| `rssi_dbm` | INTEGER | `rssi_dbm` |
| `trust_score` | INTEGER | `trust_score` |
| `explanation` | TEXT | `explanation` |
| `evidence_ref` | TEXT | `evidence_ref` |
| `recommended_action` | TEXT | `recommended_action` |

Indexes: `alerts_timestamp_idx` on `(timestamp_ms DESC, id DESC)`, plus `alerts_rule_idx` on `rule` and `alerts_bssid_idx` on `bssid`.

Writes use parameterized `INSERT OR REPLACE`. Queries use parameterized `SELECT` with optional `rule`, `severity`, `bssid`, `ssid`, `since`, and `until` predicates, ordered newest first with an optional `LIMIT`. The `query` subcommand opens the database read-only. Alert files exported with `query --json` are byte-compatible with `json_log` JSON Lines records because both call `Alert::to_json_line()`.

Retention is bounded by `history.max_rows`. Pruning deletes rows beyond that ceiling, ordered by `timestamp_ms` descending and row ID descending, so the newest alerts are retained.

## Dashboard snapshot schema `1`

Phase 4 writes one self-contained HTML file from SQLite history and/or JSONL alert files. The snapshot is embedded in `<script id="newa-data" type="application/json">` and uses `schema_version: "1"` (string). No HTTP request, external script, font, or stylesheet is needed; the browser reloads the local file for a fresh snapshot. There is no dashboard server socket.

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | Snapshot layout version, currently `"1"` |
| `title` | string | Operator-supplied `--title`, HTML-escaped in markup and JSON-escaped in data |
| `generated_at` | string | ISO-8601 UTC generation time |
| `refresh_seconds` | integer | Browser reload interval; `0` disables automatic refresh |
| `source_count` | integer | Number of `--db` plus `--jsonl` inputs |
| `severity_counts` | object | Counts by `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `alerts` | array | Alert schema `1.0` objects, newest first, each with an additional `timestamp_iso` string |
| `access_points` | array | Per-AP aggregates used by the activity table |
| `timeline` | array | Time buckets used by the alert timeline |

Each `access_points` entry contains `bssid`, `ssid`, `alerts`, `last_seen`, `max_trust_score`, and `severity_counts`. Each `timeline` entry contains `start` (Unix milliseconds), `start_iso`, and `severity_counts`. The page renders KPI cards, severity distribution, AP bars, timeline buckets, and a filterable alert history from this data.

Inputs are decoded strictly as alert schema `1.0`, filtered with the shared `HistoryFilter`, deduplicated by alert ID, sorted newest first, and capped by `--limit` (default 1000). All embedded user text is HTML- and JSON-escaped. The file is written atomically and chmodded to `0600`. No new `Alert` field is introduced; `timestamp_iso` is only a snapshot convenience derived from the existing `timestamp`.

## Integration record formats

Phase 5 exports and forwards the same versioned alerts in four local record formats. All are deterministic mappings of the alert schema `1.0` fields and do not change alert key order or introduce new alert fields.

| Format name | Encoding | Notes |
|---|---|---|
| `jsonl` | One `Alert::to_json_line()` object per line | Byte-identical to JSONL history export and `query --json` |
| `cef` | `CEF:0|notEvilWifianymore|passive-wids|1.0|<rule>|<severity>|<severity-number>|<extension>` | Pipe/equals/backslash escaping; CEF severity mapping `INFO=1`, `LOW=3`, `MEDIUM=5`, `HIGH=7`, `CRITICAL=10` |
| `leef` | `LEEF:1.0|notEvilWifianymore|passive-wids|1.0|<rule>\t<extension>` | Tab-separated extension pairs with control characters escaped |
| `splunk` | Space-separated `key=value` fields | Text values quoted and escaped; `time` is ISO-8601 UTC |

The CEF/LEEF/Splunk extensions encode the existing alert fields: ID, rule, severity, timestamp, channel, band, BSSID, SSID, `src`, `dst`, RSSI, confidence, trust score, explanation, evidence reference, and recommended action. Names differ by format (for example CEF `cs1` for BSSID and LEEF `bssid`), but no payload, credential, or new field is added.

`export` writes records to a file or stdout; file outputs are chmodded to `0600`. `forward --target file` uses the same local output behaviour, while `forward --target syslog` sends `<PRI>` plus the selected record over an AF_UNIX `SOCK_DGRAM` socket. `<PRI>` uses local0 facility (`16`) with severity codes `INFO=6`, `LOW=5`, `MEDIUM=4`, `HIGH=3`, `CRITICAL=2`. There is no HTTP, webhook, DNS, `AF_INET`, or `AF_INET6` transport. Live `monitor`/`replay` forwarding via `--forward-file`, `--forward-syslog`, and `--forward-format` is startup-only and is not rebuilt on `SIGHUP`.

## Baseline JSON schema `1.0`

The baseline schema is also unchanged. A baseline contains `schema_version`, `generated_at`, and `access_points`. Each access point records BSSID, SSID, frequencies/channels, security, fingerprint, features, RSSI range, beacon count, TSF clock estimate, mobility domain, vendor OUIs, hidden flag, and PMF capability/requirement.

The baseline is an input to passive comparison. It is not modified during monitoring; `learn` writes operational baselines, and the Phase 3B offline scenario generator writes a generated baseline for test captures.

## Scenario manifest schema `1`

Phase 3B writes one JSON manifest per generated offline scenario. It describes artefacts that were produced locally; it does not describe live capture state and has no radio, network, credential, or payload fields.

| Field | Type | Meaning |
|---|---|---|
| `manifest_schema` | string | Manifest layout version, currently `"1"` |
| `generator` | string | Generator identifier, currently `"notEvilWifianymore"` |
| `scenario` | string | Scenario name such as `benign` or `mixed` |
| `description` | string | Short human-readable description of the scenario |
| `link_type` | integer | Classic pcap data link type; generated captures use `127` (radiotap) |
| `start_timestamp_us` | integer | Exact first-packet timestamp requested through `--start-us` |
| `frame_count` | integer | Number of packets in the generated pcap |
| `baseline_ap_count` | integer | Number of access points learned from frames marked `baseline_source` |
| `files.pcap` | string | Relative generated pcap filename |
| `files.baseline` | string | Relative generated baseline JSON filename |
| `files.manifest` | string | Relative manifest filename |
| `target_rules` | array of strings | Rule IDs the scenario is intended to exercise, e.g. `ET-001` or `DA-005` |

Generated baselines use baseline JSON schema `1.0`. Only frames marked as baseline sources are passed to the learner; attack frames are excluded so replaying the generated pcap against the generated baseline exercises the documented detectors.

Example manifest:

```json
{
  "manifest_schema": "1",
  "generator": "notEvilWifianymore",
  "scenario": "benign",
  "description": "Only known, healthy AP traffic; intended to produce no alerts.",
  "link_type": 127,
  "start_timestamp_us": 1000000,
  "frame_count": 2,
  "baseline_ap_count": 1,
  "files": {
    "pcap": "benign.pcap",
    "baseline": "benign.baseline.json",
    "manifest": "benign.manifest.json"
  },
  "target_rules": []
}
```

## Validation suite manifest schema `1`

Phase 3C uses a JSON manifest for offline regression suites. It references capture files and baselines; it contains no radio state, credentials, payload data, or live capture parameters. All relative paths are resolved against the manifest's directory, and absolute paths are also accepted.

| Field | Type | Meaning |
|---|---|---|
| `validation_suite_schema` | string | Manifest layout version, currently `"1"`; any other value is rejected |
| `client_salt` | string | Optional non-empty salt used for client pseudonyms and alert IDs; defaults to `newa-validation` |
| `cases` | array | Non-empty array of case objects; names must be unique |

Each case has:

| Field | Type | Meaning |
|---|---|---|
| `name` | string | Non-empty unique case name used in the result JSON |
| `baseline` | string | Baseline JSON `1.0` path, relative to the manifest |
| `captures` | array | Non-empty array of capture objects |
| `captures[].path` | string | Non-empty pcap/pcapng path, relative to the manifest |
| `captures[].interface` | string | Optional logical adapter name; defaults to `adapter-N` in array order |
| `expect` | object | Optional expectations object |
| `expect.max_alerts` | integer | Optional maximum total emitted alerts |
| `expect.rules` | object | Optional map from rule ID to an exact integer count or a `min`/`max` object |
| `expect.rules.<RULE>.min` | integer | Optional inclusive lower bound; defaults to `0` |
| `expect.rules.<RULE>.max` | integer | Optional inclusive upper bound; omission means unbounded |
| `expected_alerts` | string | Optional path to golden alert JSONL for exact line-by-line comparison |

A rule expectation given as an integer requires exactly that count. An object may specify `min`, `max`, both, or neither; `min > max` is rejected. All integers must be non-negative unsigned values that fit the platform's `size_t`.

Golden alert files contain one unchanged `Alert::to_json_line()` record per line, using alert schema `1.0`. The line reader strips `\r` and compares without each record's trailing newline. Because the salt affects both client pseudonyms and alert IDs, golden files must be generated with the suite's `client_salt`.

Committed validation golden files are refreshed with:

```bash
NEWA_UPDATE_VALIDATION_GOLDEN=1 ./build/Release/newa_tests \
  --gtest_filter='ValidationSuiteTest.RunsAllCasesAgainstGoldenAlerts'
```

Review the diff before committing; never refresh a golden file merely to hide a regression.

### Benchmark result JSON

`benchmark` writes one JSON object to stdout:

```json
{
  "frames": 24,
  "malformed": 0,
  "alerts": 0,
  "alerts_by_rule": {},
  "frames_by_interface": { "office-main": 24 },
  "alerts_per_1000_frames": 0.0,
  "passed": true
}
```

`frames` counts successfully parsed frames; `malformed` counts frames rejected by the parser. `alerts_per_1000_frames` is `alerts * 1000 / frames`. `passed` is true only when `alerts <= --max-alerts`. Human summary text is written to stderr.

### Regression result JSON

`regression` writes one JSON object to stdout:

```json
{
  "validation_suite_schema": "1",
  "passed": true,
  "passed_cases": 3,
  "failed_cases": 0,
  "cases": [
    {
      "name": "benign-office",
      "frames": 24,
      "malformed": 0,
      "alerts": 0,
      "alerts_by_rule": {},
      "frames_by_interface": { "office-main": 24 },
      "passed": true,
      "failures": []
    }
  ]
}
```

Each `failures` entry is a human-readable string describing a baseline load failure, capture replay failure, alert-count violation, per-rule violation, or golden mismatch. `passed` is true only when the suite has at least one case and `failed_cases` is zero. Case failures and the final summary are also written to stderr.

## Release checksum manifest `SHA256SUMS.txt`

Phase 3D publishes one checksum file per release. It is plain ASCII with one record per line, sorted by filename:

```text
<64 lowercase hex SHA-256>  <filename>
```

The separator is exactly two spaces. Filenames must be relative, must not contain backslashes or `..` path components, and must not contain control characters. Duplicate filenames, malformed lines, absolute paths, and an empty file are rejected by `tools/release_artifacts.py verify`. The manifest never lists itself.

A normal release contains:

- `notevilwifianymore-<version>-source.tar.gz`
- `notevilwifianymore-<version>-linux-x86_64.tar.gz`

The source hash is byte-reproducible from the tagged commit and `SOURCE_DATE_EPOCH`; release automation uses the value in the tracked `RELEASE_DATE_EPOCH` file. The binary hash identifies the published binary build and is toolchain-dependent.

## Arch package metadata

`packaging/arch/PKGBUILD` and `packaging/arch/.SRCINFO` describe the AUR source package. They declare:

| Field | Meaning |
|---|---|
| `pkgname` / `pkgbase` | `notevilwifianymore` |
| `pkgver` | Same MAJOR.MINOR.PATCH value as the CMake project version |
| `pkgrel` | Packaging revision, reset to `1` for a new upstream version |
| `source` | Tagged source tarball and `SHA256SUMS.txt` release URLs |
| `sha256sums` | Pinned source-archive hash, then `SKIP` for `SHA256SUMS.txt` |

`PKGBUILD prepare()` extracts the pinned source hash from `sha256sums` and requires the downloaded `SHA256SUMS.txt` to contain a matching record for the source tarball. `.SRCINFO` mirrors the expanded source URLs and checksum entries so the AUR web interface matches the recipe. AUR metadata is excluded from the source tarball to avoid a self-referential checksum.

## Golden fixture note

`tests/fixtures/alerts.json` was regenerated for Phase 2A. The intentional changes are:

- client `src` and `dst` values are salted pseudonyms
- `trust_score` is populated with real explainable scores
- `evidence_ref` remains empty because the golden replay does not enable an evidence ring
- the schema version remains `"1.0"`
