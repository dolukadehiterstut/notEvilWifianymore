# Architecture and Phase 5 decisions

This document describes the runtime architecture of `notEvilWifianymore` and records the defensive interpretation chosen where the Phase 2A/2B requirements were ambiguous. Phase 4 adds a file-only dashboard and Phase 5 adds file-only alert integrations and startup-only live forwarding.

## Scope and invariants

`notEvilWifianymore` is a receive-only 802.11 WIDS. The Phase 2A hardening, Phase 2B history layer, Phase 2C sandbox, Phase 3A delivery automation, Phase 3B offline scenario generator, Phase 3C offline validation, Phase 3D packaging, Phase 4 dashboard, and Phase 5 integrations keep these invariants:

- There is no transmit path. The process never injects frames, generates live replay traffic, sends deauthentication or disassociation frames, probes networks, or cracks credentials.
- Parsers consume captured bytes; they never synthesize frames for live analysis. Evidence writing copies already-captured bytes into a pcap container.
- The offline scenario generator writes synthetic bytes into pcap files for tests. It never opens a radio, calls `pcap_open_live()`, touches nl80211, or emits frames on a channel.
- Offline validation reads pcap/pcapng files from disk and merges them by timestamp for analysis. It never opens a live adapter, captures from the air, or uses radio state as a test input.
- Release packaging builds from a tagged git source tarball with a normalized tar stream. No live capture, radio state, generated traffic, or mutable working tree is an input to a release artefact.
- The dashboard is a local HTML file with embedded schema-`1` data. It has no server socket and makes no external URL, script, font, or network request; a browser reload only reopens that file.
- Integrations read local history/JSONL alerts and write local files or AF_UNIX datagram syslog records. There are no HTTP/webhook/DNS calls, no `AF_INET`/`AF_INET6` sockets, and no data egress off-host. The seccomp profile continues to deny creation of new `AF_INET`/`AF_INET6` sockets.
- The application does not interpret or log data-payload contents such as credentials.
- All externally supplied limits are validated before they affect detection, alerting, or evidence retention.
- The alert JSON schema remains `"1.0"`. New information is expressed through existing fields.

## Process and data flow

```text
pcap RX threads (one per interface)
  -> bounded SpscRing<RawPacket>
  -> parse_frame(ByteView, CaptureMeta)
  -> Pipeline::process(Frame, now_ms, captured_bytes)
       -> original bytes to EvidenceRing (only when enabled)
       -> make_frame_event() with pseudonymized client addresses
       -> TrustScorer::observe() for beacons/probe responses
       -> 13 detectors through DetectorContext
  -> AlertManager::emit()
       -> rule enable/disable and overrides
       -> minimum severity
       -> dedup / cooldown / global rate limit
       -> Pipeline::enrich()
            -> TrustScorer::score() and explanation factor text
            -> EvidenceRing::write_for_alert() when enabled
       -> AlertSinkAdapter
            -> ConsoleOutput
            -> JsonlOutput
       -> SqliteSink (only when history.enabled)
            -> SqliteHistory::insert() + bounded prune
       -> AlertForwarder (only when live forwarding is enabled)
            -> local file and/or local AF_UNIX SOCK_DGRAM syslog

Offline path (dashboard / export / forward):
  SQLite history + JSONL alerts (read-only)
   -> alert_io::load_alerts() (strict schema 1.0 decode, shared filter,
      ID dedupe, newest-first sort, --limit)
   -> dashboard::generate() -> atomic local HTML file (mode 0600)
   -> integrations::format_alert() -> jsonl / cef / leef / splunk
   -> local file (mode 0600) or <PRI>-framed AF_UNIX syslog datagram
```

`Pipeline` owns the baseline, baseline view, detector state, alert manager, trust scorer, and evidence ring. It is driven by the single analysis loop; capture threads feed it through bounded rings. `DetectorContext` is rebuilt per processing step with the current immutable-by-convention detector config.

## Configuration pipeline

`load_effective_config()` is the single source of truth for startup and reload:

1. Select YAML: explicit `-c/--config`, otherwise `discover_config_path()`.
2. Auto-discovery order: `$NEWA_CONFIG` if it names a regular file, `/etc/notevilwifianymore/config.yaml`, then `./config.yaml`. The selected source is logged.
3. Load YAML defaults and validate YAML syntax and severity names.
4. Apply environment overrides.
5. Apply explicit CLI overrides last.
6. Load and validate the rules file.
7. Validate for the active subcommand.

Precedence is therefore **CLI > environment > YAML > built-in defaults**. CLI-bound values are stored separately in `CliOptions` so YAML loading cannot overwrite an explicit flag. `Config::load()` itself no longer loads rules; this is deliberate so rules are resolved after environment and CLI overrides are known.

`validate_for_mode()` differs by mode:

- `baseline-diff` and `query` skip interface validation.
- `scenario`, `benchmark`, `regression`, `dashboard`, `export`, and `forward` skip configuration discovery and validation entirely because they are file-only modes.
- `replay` substitutes a temporary `offline-replay` interface name for validation, so `-i` is not required.
- `learn` and `monitor` require at least one interface.

## Runtime reload

`SIGINT` and `SIGTERM` set the stop flag. `SIGHUP` sets a reload flag consumed by the monitor loop.

A reload repeats `load_effective_config()` and `validate_for_mode()` before any state is changed. `Pipeline::update_runtime()` then constructs replacement rule sets, evidence rings, detector lists, configuration values, and salt strings before committing them. If validation fails or an allocation throws, the live pipeline keeps its previous state.

Reloadable:

- detector thresholds and state limits
- alert policy, minimum severity, and dedup limits
- rule overrides
- client salt and raw-MAC privacy flag
- evidence configuration (a new evidence ring replaces the old one)

Not reloadable without a restart:

- interface list and capture handles
- channel plan, dwell time, and hopper handles
- JSONL sink list and destination
- SQLite history sink, path, and `max_rows`
- runtime forwarding sinks (`--forward-file`, `--forward-syslog`, `--forward-format`); they are not rebuilt by a reload
- privilege-drop state and seccomp sandbox state

## Privacy decisions

Decision: **client MAC addresses are pseudonymized by default; BSSIDs and group addresses remain readable.**

`make_frame_event()` compares each address with the frame's BSSID and with `is_group_addressed()`. BSSID and group addresses are emitted as normal colon-separated MACs. Other addresses become `pseudonymize_mac(mac, client_salt)`, which returns `client-` plus 16 hex digits derived from FNV-1a over the salt and raw address.

Rationale: BSSIDs are infrastructure identifiers needed for investigation, while client hardware addresses are personal-ish identifiers that are not required for the ET/DA rules. Pseudonymity is stable for a fixed salt so analysts can still correlate a client across alerts.

Opt-in raw client addresses are available through `--raw-macs`, `NEWA_RAW_MACS`, or `privacy.raw_macs: true`. This is recorded because the requirement did not specify whether BSSIDs should also be pseudonymized; the safest useful interpretation is to protect clients while retaining operator-actionable infrastructure identifiers.

## Trust scoring

Decision: **keep the alert schema at `"1.0"` and append trust details to `explanation` instead of adding a new alert field.**

`TrustScorer` is entirely local and passive. It observes BSSID, SSID, security mode, IE fingerprint, RSSI range, TSF values, and wall-clock observation times from beacons/probe responses. It also records how many alerts were seen for a BSSID and the worst severity.

The 0..100 score is the sum of seven bounded factors:

| Factor | Maximum | Source |
|---|---:|---|
| baseline | 30 | Known BSSID and SSID match |
| fingerprint | 20 | IE fingerprint matches the learned AP |
| security | 15 | Security posture matches the learned AP |
| clock | 15 | TSF slope matches the learned AP; resets are not penalized |
| RSSI | 10 | Observed range is near the learned range |
| age | 5 | Recency of the latest observation |
| alerts | 5 | Alert count and worst severity penalty |

The exact text `baseline=x/30 fingerprint=x/20 ... => total` is appended to `explanation` as `[trust ...]`. A score is an investigative hint derived from passive evidence, not a verdict.

## Evidence decisions

Decision: **evidence is opt-in, bounded, and referenced by a deterministic filename; no alert-schema field was added.**

`EvidenceRing` keeps a per-interface deque of `EvidenceFrame` objects. Each frame stores the original captured bytes, link type, timestamp, and interface name. Frames are recorded before parsing, and only when evidence is enabled.

When an alert is emitted and evidence is enabled, `write_for_alert()` selects the last-used interface ring (or the first available ring), filters frames by link type, writes a classic little-endian pcap atomically via a `.tmp` file plus rename, and returns the filename. The name is `newa-<alert-id>-<sequence>.pcap`, where the alert ID is sanitized to safe characters. Sequence numbers make references deterministic within a run.

Retention bounds:

- `frame_capacity`: frames per interface ring
- `max_alerts`: number of pcap artefacts retained
- `max_bytes`: total bytes of retained artefacts

Oldest artefacts are removed first when either count or byte budget is exceeded. All zero values are rejected by validation when evidence is enabled; `max_bytes` is additionally clamped to at least one byte at ring construction.

Evidence pcap files contain raw captured bytes and can therefore contain raw client MACs and data-payload bytes. They are disabled by default and must be stored with restricted permissions. No payload parser or credential decoder exists.

## History decisions

Decision: **history is opt-in, local-only, and stores only the already-defined `Alert` fields.**

`SqliteHistory` opens a single database with `sqlite3_open_v2()`. Creation mode uses `READWRITE | CREATE | FULLMUTEX` and initialises a `history_meta` table plus an `alerts` table with one column per alert field. A `history_schema` metadata key (`"1"`) and an `alert_schema` key (`"1.0"`) record the layout; opening an existing database with an unsupported `history_schema` is an error. Query mode uses `SQLITE_OPEN_READONLY`, so `query` can never modify history.

`SqliteSink` is an `AlertSink` attached to `AlertManager`, so it receives exactly the same enriched alert as console and JSONL outputs. It serialises writes with a mutex, uses `INSERT OR REPLACE` keyed by alert ID, and prunes on a bounded interval (every 64 inserts) by deleting rows beyond `history.max_rows` ordered by timestamp and row ID. Every SQL value is supplied through `sqlite3_bind_*`; filter text is never concatenated into a query.

The database file and its WAL/SHM companions are chmodded to `0600`. When `NEWA_DROP_UID`/`NEWA_DROP_GID` are set, `prepare_sqlite_sink()` creates and chowns the files before privilege drop so the service account retains write access. History is enabled by `history.enabled`, `--history`, `--db`, or `NEWA_DB`; a `database:` path by itself does not enable it. History settings are startup-only and are not changed by `SIGHUP` reload.

`run_query()` builds a `HistoryFilter` from CLI options, then either counts matches or retrieves alerts ordered newest first. It opens the database read-only, writes results to stdout or `--output`, and keeps JSONL stdout clean by routing banner and logs to stderr. No payload bytes, packet captures, or credential material are written to the database.

## Sandbox decisions

Decision: **the sandbox is opt-in, fixed, and fails closed when requested.**

Activation is available through `sandbox.enabled: true`, `--sandbox`, or `NEWA_SANDBOX=1`. CLI wins over environment, which wins over YAML. There is deliberately no per-syscall configuration: a small fixed profile is easier to review and cannot be accidentally widened by a typo.

Timing is part of the security model:

1. `prepare_sandbox()` sets `PR_SET_NO_NEW_PRIVS` before capture/hopper threads are created, so every thread inherits it.
2. Privileged setup opens pcap and nl80211 handles, and all worker threads start.
3. Optional privilege drop runs.
4. `install_sandbox()` loads an allowlist with `SCMP_FLTATR_CTL_TSYNC`, so the filter applies to every existing thread.
5. No code path creates a new thread after installation. In particular, `clone3()` is denied because libseccomp cannot inspect its flag structure; glibc otherwise uses `clone3()` for `std::thread`.

The default action is `SCMP_ACT_ERRNO(EPERM)`. Allowed calls cover startup-independent runtime work: file/SQLite/evidence I/O, signal and scheduling primitives, futex, time, memory management, logging, I/O on already-open descriptors, `AF_UNIX` sockets for syslog, and `AF_NETLINK`/`NETLINK_GENERIC` sockets for channel hopping. `clone()` is allowed only with `CLONE_THREAD`; `prctl()` is limited to `PR_SET_NAME`/`PR_GET_NAME`.

Denied calls include `execve`, `execveat`, `fork`, unrestricted `clone`, `clone3`, `ptrace`, BPF/perf operations, and creation of new `AF_INET`/`AF_INET6` sockets. Generic `connect`/`sendmsg`/`recvmsg` remain allowed for syslog and netlink; without an allowed socket creation path they cannot become outbound network access.

If `TSYNC`, `NO_NEW_PRIVS`, context creation, or filter loading fails, an enabled sandbox aborts the run instead of continuing unsandboxed. In live modes the already-started capture and hopper threads are stopped before returning the error.

Limitations: this is a syscall filter, not a path or capability policy. It does not restrict which already-open files or descriptors may be used, and it does not replace privilege drop, filesystem permissions, or a service manager's capability bounding set. Sandbox state is startup-only and is never changed by `SIGHUP`.

## Rule override decisions

Decision: **validate rule overrides at load time and map only five rule IDs to detector thresholds.**

A rules file accepts either `rules:` containing rule-ID mappings or a root mapping keyed directly by rule IDs. Every rule ID must be one of ET-001..ET-008 or DA-001..DA-005. Severities use `severity_from_string()` and are case-insensitive. Confidence must be within `0.0..1.0`.

Only rules with a documented detector threshold accept `threshold`:

| Rule | Detector key | Range |
|---|---|---:|
| `ET-005` | `sequence_backstep_threshold` | 1..65535 |
| `ET-006` | `karma_ssid_threshold` | 1..1000 |
| `ET-008` | `beacon_flood_bssids` | 1..10000 |
| `DA-001` | `deauth_rate_threshold` | 1..10000 |
| `DA-004` | `deauth_burst_threshold` | 1..10000 |

Applying a threshold to any other rule is rejected rather than ignored. `with_rule_thresholds()` produces a copied `DetectorConfig`; the original remains untouched. Rule enable/disable and severity/confidence overrides are applied in `AlertManager::emit()` before severity filtering.

## Output and stream routing

Decision: **JSONL stdout stays clean.**

When `json_log_path == "-"`, JSON Lines alerts go to stdout; the banner, human console output, replay summary, `--dry-run` output, and spdlog console output go to stderr. `ConsoleOutput` has an explicit `use_stderr` mode, and `main()` selects `std::cerr` for human output whenever JSONL stdout is active.

`--json-log` is a flag that sets `json_log_path = "-"`. A file destination is configured with `json_log:` in YAML or `NEWA_JSON_LOG=/path`.

## Replay decisions

Decision: **replay does not require a capture interface.**

CLI11 parses `-r/--read` as required for `replay`. Validation temporarily supplies `offline-replay` when `interfaces` is empty. The actual replay path uses `pcap_open_offline()` directly, accepts radiotap link type `127` and raw 802.11 link type `105`, skips packets larger than `kMaxPacketBytes`, and records the pcap link type so evidence frames match their container.

## Scenario generator decisions

Decision: **scenario generation is deterministic, offline-only, and uses the same parser/detector pipeline when replayed.**

`newa::scenario::generate()` builds a fixed packet sequence in memory from the selected `Kind`, the `--start-us` timestamp, and reviewed constants. It writes a classic pcap file with link type `127`, a baseline JSON learned only from packets marked `baseline_source`, and a schema-`1` manifest. Attack packets are deliberately excluded from baseline learning so `replay` can validate the matching detectors. No random source, wall clock, radio state, live pcap handle, or nl80211 operation participates in generation.

The top-level `scenario` subcommand is dispatched before signal-handler installation, sandbox preparation, and the live banner. It deliberately does not discover, load, or validate a runtime configuration; the output directory and timestamp are the only environment-dependent inputs. The `mixed` scenario emits frames that cover ET-001..ET-008 and DA-001..DA-005, while `benign` is expected to emit no alerts.

## Validation decisions

Decision: **validation is offline-only, deterministic, and uses the same parser/detector pipeline as replay.**

`newa::validation::run_capture_set()` opens each capture with `pcap_open_offline()`. Link types `127` (radiotap) and `105` (raw 802.11) are accepted; packets larger than 4096 bytes are skipped, invalid timestamps are rejected, and each run is capped at one million packets. Packets from all inputs are stably sorted by timestamp, then input index, then per-capture sequence number. That deterministic merge models several adapters without opening a radio. Each `CaptureMeta` carries the logical `interface_name`, and results expose `frames_by_interface` so multi-adapter replay is observable.

`benchmark` loads a baseline, replays one or more benign captures with a fixed client salt, and compares emitted alerts with `--max-alerts`. `regression` loads a schema-`1` suite manifest, resolves all relative paths against the manifest directory, replays each case, checks total and per-rule expectations, and optionally compares exact golden alert JSONL lines. Golden lines come from `Alert::to_json_line()` with the trailing newline removed by the line reader, so comparison is exact and schema changes are caught.

Both subcommands are dispatched before signal handlers, sandbox setup, config discovery, and the live banner, just like `scenario`. They use a fresh `DetectorConfig{}` and `AlertPolicy{}` so validation measures the documented defaults unless the suite changes its baseline or salt. JSON results go to stdout; human summaries and failures go to stderr. A nonzero exit status means a benchmark budget or suite expectation failed.

## Packaging and release decisions

Decision: **source archives are reproducible, AUR metadata is excluded, and checksums are verified before publication.**

`tools/release_artifacts.py build` creates the source archive with `git archive` over tracked files at a named commit. Every tar member is sorted and rewritten with fixed ownership, fixed mode-derived metadata, and a fixed mtime; the gzip header carries no filename or timestamp. `SOURCE_DATE_EPOCH` is resolved from an explicit CLI argument, then the environment, then the commit timestamp. CI and release automation pass the tracked `RELEASE_DATE_EPOCH` file explicitly so merge commits cannot change the pinned hash. The same inputs therefore produce byte-identical source archives.

The binary archive is assembled from a compiled executable, documentation, license, and example rules file with the same tar/gzip normalization. It is deterministic for a given binary and epoch, but it is not reproducible across toolchains; its checksum is published for integrity, not as a cross-compiler identity.

AUR-only files under `packaging/arch/` are excluded from the source archive. If they were included, the pinned source checksum in `PKGBUILD` would be self-referential. `PKGBUILD` downloads the tagged source archive and `SHA256SUMS.txt`, pins the source archive hash, and verifies in `prepare()` that the published checksum file agrees. `SHA256SUMS.txt` itself uses `SKIP` in `sha256sums` because it contains the toolchain-dependent binary hash.

CMake install rules use `GNUInstallDirs`: the executable goes to `bin`, docs to `share/doc/notevilwifianymore`, the license to `share/licenses/notevilwifianymore`, and the example rules file to `share/notevilwifianymore`. `DESTDIR` staging is supported for `makepkg` and CI install checks.

## Dashboard decisions

Decision: **the dashboard is a static, self-contained local file, not a service.**

`dashboard::generate()` calls the shared `alert_io::load_alerts()` over one or more `--db` files and/or `--jsonl` files, applies the same `HistoryFilter` used by `query`, deduplicates alert IDs, sorts newest first, and caps the result with `--limit` (default 1000). It then builds a schema-`1` snapshot in `<script id="newa-data" type="application/json">` alongside inline CSS and JS. Every embedded user-controlled string is HTML-escaped for markup and JSON-escaped by the JSON serializer; the template has no external URLs, scripts, fonts, or network calls.

A `<meta http-equiv="refresh">` tag reloads the local file at `--refresh-seconds` (default 30, `0` disables it). "Live" behaviour therefore means an external local process regenerates the same file; the dashboard never binds a port or accepts a connection. Output is written atomically via a temporary file and rename, then set to mode `0600`. Like `scenario`, `benchmark`, and `regression`, the subcommand is dispatched before signal handlers, sandbox setup, config discovery, and the live banner.

Alert records inside the snapshot remain alert schema `1.0`. The only added field is a `timestamp_iso` convenience value inside each embedded alert record; the snapshot itself uses schema `1`, and no new `Alert` field was introduced.

## Integrations decisions

Decision: **integrations are deterministic, local-only encodings of the existing alert schema.**

`alert_io` provides the strict schema-`1.0` decoder and the shared source/filter/dedupe/sort path for both `export` and `forward`. `integrations::format_alert()` emits newline-terminated records for `jsonl`, `cef`, `leef`, and `splunk`. JSONL is exactly `Alert::to_json_line()`; the other three are stable, local mappings of the same fields with escaped delimiters and fixed field order. They are record formats, not new alert schemas.

`export` writes to a path or stdout; file output is created with mode `0600`. `forward` targets either that same local file behaviour or a local AF_UNIX datagram syslog socket. Syslog records are `<PRI>` (local0 facility plus a severity derived from the alert level) followed by the selected structured payload, sent with `SOCK_DGRAM`. No HTTP, webhook, DNS, `AF_INET`, or `AF_INET6` client is used, and no socket is opened for listening. The fixed seccomp allowlist continues to deny new `AF_INET`/`AF_INET6` socket creation while permitting `AF_UNIX` for syslog.

`monitor` and `replay` may attach the same forwarder via startup-only `--forward-file`, `--forward-syslog`, and `--forward-format`. Because sinks are constructed at startup, a validated `SIGHUP` reload updates detector/alert/privacy/rule/evidence state but does not rebuild or retarget them; a restart is required. The three file-only subcommands `dashboard`, `export`, and `forward` skip config discovery, signal handlers, sandbox setup, and the live banner.

## Non-goals and threat model

The detector treats observed frames as untrusted input. Parsers reject truncated, malformed, or unknown fields instead of guessing; malformed frames are counted, not alerted on. Configuration and rules files are trusted operator input but are still validated so a typo cannot silently weaken detection.

Out of scope and intentionally absent:

- any frame transmission, injection, active scanning, live replay generation, or deauthentication generation
- credential cracking or payload/content decoding
- external reputation services, HTTP/webhook/DNS calls, or any `AF_INET`/`AF_INET6` egress
- a dashboard server, listening socket, or hosted dashboard; only local file snapshots exist

## Test coverage

Phase 2A added focused tests for rule loading and validation, override application, YAML defaults, CLI/environment/YAML precedence, mode-specific validation, config discovery, privacy pseudonyms, trust scoring, evidence pcap writing, pipeline enrichment, and stderr console routing. Phase 2B adds SQLite round-trip and field-preservation checks, filter/count/prune coverage, read-only and schema-version rejection, bounded sink retention, history config/environment loading, and query CLI parsing. Phase 2C adds sandbox config/environment/CLI precedence, opt-in no-op behavior, and a forked child that verifies allowed file/netlink calls still work while `AF_INET` sockets and `execve` return `EPERM`. Phase 3B adds scenario name parsing, generation of all ten scenarios, byte-level determinism, generated baseline/manifest validation, benign zero-alert replay, mixed-scenario replay across all target rules, and scenario CLI parsing. Phase 3C adds benchmark CLI parsing, benign zero-alert and over-budget benchmarks, timestamp-merged multi-adapter replay with per-interface counts, all three golden validation cases, golden drift detection, and suite schema rejection. Phase 3D adds Python packaging tests for deterministic source/binary archives, normalized tar metadata, AUR metadata exclusion, checksum tampering, unsafe checksum filenames, expected-file enforcement, `SOURCE_DATE_EPOCH` precedence, invalid inputs, and `PKGBUILD`/`.SRCINFO` consistency. Phase 4 adds dashboard CLI validation, embedded snapshot generation, HTML/JSON escaping, restricted output permissions, invalid-JSONL rejection, and empty-snapshot handling. Phase 5 adds strict alert decoding, cross-source deduplication/filtering/sorting, deterministic CEF/LEEF/Splunk encodings, local file and AF_UNIX datagram forwarding, and export/forward/live-forwarding CLI parsing. The verified suite has 107/107 CTest tests: 106 GoogleTest cases plus one packaging `unittest` entry (previously 95/95). The pcap golden fixture was refreshed intentionally in Phase 2A to reflect pseudonymous client addresses, real trust scores, and empty evidence references; Phases 2B, 2C, 3B, 3C, 3D, 4, and 5 do not change it.
