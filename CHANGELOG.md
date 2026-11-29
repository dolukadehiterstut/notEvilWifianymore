# Changelog

All notable changes to `notEvilWifianymore` are documented here. The project follows semantic versioning for the package version; phase headings describe increments within `0.1.0`.

## Phase 5 - 2026-11-29

Local alert integrations: deterministic export formats, local forwarding, and startup-only live sinks. No live-capture, radio, detector, or alert-schema behavior changed.

### Added

- `newa::alert` strict JSON decoder and shared source loader in `include/newa/alert/alert_io.hpp` and `src/alert/alert_io.cpp`. It accepts only alert schema `1.0` objects with all expected fields, loads one or more read-only SQLite history files and/or JSONL alert files, applies the shared `HistoryFilter`, deduplicates by alert ID, and returns the newest alerts first.
- `newa::integrations` module in `include/newa/integrations/integrations.hpp` and `src/integrations/integrations.cpp` with deterministic `jsonl`, `cef`, `leef`, and `splunk` encodings of the existing alert `1.0` fields. `jsonl` output is byte-identical to `Alert::to_json_line()`.
- Top-level `export` subcommand with repeatable `--db`/`--jsonl`, the shared filters (`--rule`, `--severity`, `--bssid`, `--ssid`, `--since`, `--until`), `--limit` (default 1000), `--format jsonl|cef|leef|splunk` (default `jsonl`), and required `--output PATH|-`. File output is created with mode `0600`.
- Top-level `forward` subcommand with the same sources, filters, and limit, `--target file|syslog` (default `file`), `--format`, file `--output PATH|-`, and syslog `--socket AF_UNIX_PATH`. Syslog records are `<PRI>` framing plus the selected structured payload over AF_UNIX `SOCK_DGRAM`; no HTTP/webhook/DNS/`AF_INET`/`AF_INET6` egress exists.
- Startup-only `--forward-file`, `--forward-syslog`, and `--forward-format` options for `monitor`/`replay`, enabling the same local forwarder sink at runtime. Forwarding sinks are not rebuilt on `SIGHUP`.
- Eight GoogleTest cases in `tests/test_phase5.cpp` covering strict alert decoding, source loading/dedup/filtering, deterministic structured encodings, file forwarding, local AF_UNIX datagram forwarding, integration CLI parsing, option rejection, and live-forwarding CLI parsing.
- `integration-smoke` CI job and matching release-workflow smoke check, plus integration documentation in `README.md`, `docs/ARCHITECTURE.md`, `docs/SCHEMA.md`, `docs/RELEASING.md`, `CONTRIBUTING.md`, `SECURITY.md`, and the pull request template.

### Changed

- Expected CTest count increased from 99 to **107/107** (106 GoogleTest cases plus the packaging `unittest` suite); the count before Phase 4 was 95/95 (94 + 1), so the overall change is 95 -> 107.
- Version/phase line, status table, CLI reference, source map, schemas, smoke checks, and release notes now describe Phase 5 integrations.
- Earlier changelog lines that called a dashboard a future phase are historical statements about their respective phases; Phase 4 delivered the dashboard and Phase 5 adds local integrations.

### Non-goals

- No TX, injection, live replay generation, deauthentication generation, credential cracking, or payload parsing was added.
- No external network calls, webhook/HTTP clients, DNS lookups, `AF_INET`/`AF_INET6` sockets, or listening sockets were added. AF_UNIX local syslog is the only socket-based output.
- Alert schema `1.0` keeps its key order and gains no fields; history schema `1`, baseline schema `1.0`, dashboard snapshot schema `1`, and all runtime detector behavior are unchanged.

### Fixed

- CMake configuration now uses `SQLite3::SQLite3` only when that imported target exists and otherwise falls back to `SQLite::SQLite3`. This restores compatibility with the declared CMake 3.16 minimum and with the older CMake used by CI runners, where configure previously failed before any tests ran.
- seccomp comparisons now use explicit `scmp_arg_cmp` values with `seccomp_rule_add_array()` instead of `SCMP_A*()` compound literals, so the strict C++17 build no longer fails under clang's `-Wc99-extensions` and `-Wmissing-field-initializers`. The allowlist is unchanged.
- The shared test frame helper now casts the frame subtype to `unsigned int` before shifting, removing clang's `-Wsign-conversion` error in the strict test build.

## Phase 4 - 2026-11-29

File-only dashboard: a static, self-contained local HTML snapshot generated from SQLite history and/or JSONL alerts. No live-capture, radio, detector, or alert-schema behavior changed.

### Added

- `newa::dashboard` module in `include/newa/dashboard/dashboard.hpp` and `src/dashboard/dashboard.cpp` that builds a self-contained HTML report with embedded schema-`1` JSON, inline CSS/JS, and no external URLs, scripts, fonts, or network calls.
- Top-level `dashboard` subcommand with repeatable `--db`/`--jsonl`, shared filters (`--rule`, `--severity`, `--bssid`, `--ssid`, `--since`, `--until`), `--limit` (default 1000), required `--output <html>`, `--title`, and `--refresh-seconds` (default 30, `0` disables). The browser reloads the local file for "live" snapshots; no dashboard server is started.
- Dashboard views: KPI cards, severity distribution, AP activity table with bars, alert timeline buckets, and a filterable alert history. Embedded user text is HTML- and JSON-escaped; output is atomic and created with mode `0600`.
- Four GoogleTest cases in `tests/test_phase4.cpp` covering dashboard CLI parsing, input/refresh validation, embedded snapshot generation with escaping and restricted permissions, and invalid-JSONL/empty-snapshot handling.
- `dashboard-smoke` CI job and matching release-workflow smoke check, plus dashboard documentation in `README.md`, `docs/ARCHITECTURE.md`, `docs/SCHEMA.md`, `docs/RELEASING.md`, `CONTRIBUTING.md`, `SECURITY.md`, and the pull request template.

### Changed

- Expected CTest count increased from 95 to 99; Phase 5 later raised it to 107/107 (106 GoogleTest cases plus the packaging `unittest` suite).
- Status, CLI reference, architecture data flow, schemas, smoke checks, and release notes now describe the file-only dashboard.
- Historical "dashboard not implemented" statements in earlier phase entries remain as written because they describe those phases; the Phase 3D roadmap wording is now superseded by Phase 4.

### Non-goals

- No TX, injection, live replay generation, deauthentication generation, credential cracking, or payload parsing was added.
- No dashboard server, listener, external URL, script, font, network call, or telemetry was added.
- Alert schema `1.0`, baseline schema `1.0`, history schema `1`, scenario manifest schema `1`, validation suite manifest schema `1`, and live detector behavior are unchanged.

## Phase 3D - 2026-11-28

Arch Linux packaging, reproducible release archives, and release checksum verification. No live-capture, radio, detector, or schema behavior changed.

### Added

- `tools/release_artifacts.py` with `build` and `verify` subcommands. It creates byte-reproducible source/binary tarballs, normalizes tar metadata and gzip headers, writes sorted `SHA256SUMS.txt`, and validates checksum filenames and expected artefact sets.
- AUR-ready `packaging/arch/PKGBUILD`, `packaging/arch/.SRCINFO`, and `packaging/arch/README.md`. The recipe builds only from the tagged release source tarball, pins its SHA-256, and cross-checks `SHA256SUMS.txt` in `prepare()`.
- CMake install rules using `GNUInstallDirs` for the executable, documentation, license, and `config/rules.example.yaml`.
- Python packaging tests registered as one CTest entry, covering deterministic rebuilds, tar normalization, AUR metadata exclusion, checksum tampering, unsafe checksum filenames, expected-file enforcement, `SOURCE_DATE_EPOCH` precedence, invalid inputs, and PKGBUILD/`.SRCINFO` consistency.
- `packaging-smoke` CI job for packaging syntax, install layout, deterministic archives, checksum verification, and AUR checksum consistency. The release workflow now uses the release script and verifies the AUR source checksum before publishing.
- Packaging and release documentation in `README.md`, `docs/RELEASING.md`, `docs/ARCHITECTURE.md`, `docs/SCHEMA.md`, `CONTRIBUTING.md`, `SECURITY.md`, and the pull request template.

### Changed

- Expected CTest count increased from 94 to 95.
- Release notes now state that archives are rebuilt deterministically and checksums are verified.
- The roadmap now lists Arch packaging as delivered and leaves other distributions, dashboards, service units, and man pages for later phases.

### Non-goals

- No TX, injection, live replay generation, deauthentication generation, credential cracking, or payload parsing was added.
- Release archives contain no live capture, radio state, credentials, or generated attack traffic.
- AUR metadata is excluded from the source tarball so its pinned checksum cannot become self-referential.
- Alert schema `1.0`, baseline schema `1.0`, history schema `1`, scenario manifest schema `1`, validation suite manifest schema `1`, and all runtime detector behavior are unchanged.

## Phase 3C - 2026-11-28

Offline detection validation: false-positive benchmarks, multi-adapter capture merging, and golden regression suites. No live-capture, radio, or detector behavior changed.

### Added

- `newa::validation` module with offline `run_capture_set()`, `run_false_positive_benchmark()`, `load_suite()`, `run_suite()`, and JSON result serializers.
- Top-level `benchmark` subcommand with `-b/--baseline`, repeatable `-r/--read`, repeatable `--interface`, `--max-alerts`, and `--client-salt`. It reports alert counts, per-rule counts, frames per interface, alerts per 1000 frames, and pass/fail.
- Top-level `regression` subcommand with `-s/--suite`. It validates manifest schema `1`, replays each case, checks total and per-rule expectations, compares exact golden alert JSONL, and reports per-case failures.
- Offline multi-adapter model: captures are merged by timestamp, input index, and sequence number; each frame keeps its logical `interface_name`; all replay uses `pcap_open_offline()` only.
- Validation suite manifest schema `1` with relative capture/baseline/golden paths, optional suite `client_salt`, `expect.max_alerts`, and `expect.rules` bounds.
- Deterministic validation fixtures: `benign-office.pcap`, `office-baseline.json`, `multi-adapter-west.pcap`, `multi-adapter-east.pcap`, `validation-suite.json`, and three golden alert JSONL files. `tests/fixtures/generate_validation_fixtures.py` regenerates captures, baseline, and manifest.
- Nine GoogleTest cases covering CLI parsing, offline config bypass, benign benchmark budgets, alert-budget failure, timestamp-merged multi-adapter replay, all golden suite cases, golden drift detection, and manifest schema rejection.
- `validation-smoke` CI job and release-workflow validation smoke check.
- Validation documentation in `README.md`, `docs/ARCHITECTURE.md`, `docs/SCHEMA.md`, `docs/RELEASING.md`, `CONTRIBUTING.md`, and `SECURITY.md`.

### Changed

- Expected test count increased from 85 to 94.
- Version/phase line, status table, command reference, validation section, architecture/source map, schemas, recipes, testing, FAQ, glossary, and roadmap now describe Phase 3C.
- Benchmark and regression modes skip config discovery/validation, sandbox preparation, signal handlers, and the live banner. JSON results go to stdout; human summaries and failures go to stderr.

### Non-goals

- No TX, injection, live replay generation, deauthentication generation, credential cracking, or payload parsing was added.
- Validation never opens a radio, calls `pcap_open_live()`, touches nl80211, or uses wall-clock or random test data.
- Alert schema `1.0`, baseline schema `1.0`, history schema `1`, scenario manifest schema `1`, live detector behaviour, and runtime configuration behavior are unchanged.
- Committed fixtures are synthetic real-world-shaped captures; operators are responsible for redacting any capture before sharing it.

## Phase 3B - 2026-11-28

Deterministic offline scenario generation for regression testing and documentation. No live-capture, radio, or detector behavior changed.

### Added

- `newa::scenario` module with ten fixed scenarios: `benign`, `evil-twin`, `security-downgrade`, `unexpected-channel`, `fingerprint-mismatch`, `sequence-anomaly`, `karma`, `beacon-flood`, `deauth`, and `mixed`.
- Top-level `scenario` subcommand with `--list`, `--name`, `--output-dir`, and `--start-us`. It skips config discovery, sandbox preparation, signal handlers, and the live banner because generation is file-only.
- Generated `<name>.pcap`, `<name>.baseline.json`, and `<name>.manifest.json` artefacts. Captures use radiotap link type `127`; baselines are learned only from frames marked as baseline sources.
- Scenario manifest schema `1` with generator, scenario, description, filenames, link type, start timestamp, frame count, baseline AP count, and target rule IDs.
- Seven GoogleTest cases covering name parsing, generation of every scenario, byte-level determinism, baseline-source exclusion, benign zero-alert replay, mixed replay across all target rules, and CLI parsing.
- Documentation for scenario usage and manifest fields in `README.md`, `docs/ARCHITECTURE.md`, `docs/SCHEMA.md`, and `docs/RELEASING.md`, plus a CI smoke check that generates and replays a mixed capture.

### Changed

- Expected test count increased from 78 to 85.
- CI smoke tests now include offline scenario generation and replay in addition to existing sandboxed CLI checks.

### Non-goals

- No TX, injection, live replay generation, deauthentication generation, credential cracking, or payload parsing was added.
- Scenario generation never opens a radio, uses live pcap capture, calls nl80211, reads the wall clock, or uses randomness.
- Alert schema `1.0`, baseline schema `1.0`, history schema `1`, and live detector behavior are unchanged.
- Dashboard and packaging remain future phases.

## Phase 3A - 2026-11-28

Delivery automation and repository policy for the passive WIDS. No runtime behavior or radio capability changed.

### Added

- `.github/workflows/ci.yml` with a GCC/Clang Debug/Release matrix, full `ctest` runs, ASan/UBSan/TSan jobs, GCov/LCOV coverage artifacts, and sandboxed CLI smoke checks for `monitor --dry-run`, `baseline-diff`, `replay`, and `query`.
- `.github/workflows/release.yml` for `v*` tags: version/tag verification, build and test gates, sandboxed replay smoke check, source and Linux x86_64 binary archives, `SHA256SUMS.txt`, workflow artifacts, and GitHub Release creation/update via `gh`.
- Repository policy documents: `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `docs/RELEASING.md`.
- GitHub issue forms for bugs, feature requests, and questions, plus a pull request checklist and weekly GitHub Actions dependency updates.
- README CI/release/license/passive-only badges and links to the new policy and release documentation.

### Changed

- README status, testing, operations, roadmap, and contributing sections now describe Phase 3A delivery while preserving the Phase 2C runtime feature set.
- README now has layered paths for operators and engineers: a 60-second overview, adapter preflight checks, alert triage guidance, operator recipes, an expanded architecture/source map, FAQ, and glossary.
- CI sanitizer jobs exclude only the in-child seccomp enforcement test because sanitizer runtimes use syscalls outside the fixed allowlist; the normal compiler/build matrix still runs it.
- Expected runtime test count remains 78/78; no golden fixtures were changed.

### Non-goals

- No TX, injection, replay generation, deauthentication generation, credential cracking, or payload parsing was added.
- No runtime detector, parser, configuration, or schema behavior changed.
- Scenario generation, dashboard, and packaging remain future phases.

## Phase 2C - 2026-11-28

An opt-in, restrictive libseccomp sandbox for the passive WIDS. No offensive capability was added.

### Added

- Fixed libseccomp allowlist with default `SCMP_ACT_ERRNO(EPERM)`, `PR_SET_NO_NEW_PRIVS`, and `TSYNC` applied across all existing worker threads.
- Opt-in activation via `sandbox.enabled: true`, `--sandbox`, and `NEWA_SANDBOX=1`; CLI > environment > YAML precedence.
- `newa::prepare_sandbox()`/`newa::install_sandbox()` with fail-closed error reporting and cleanup of started threads when activation fails.
- Build dependency on `libseccomp` via `pkg_check_modules(... REQUIRED libseccomp)`.
- Three GoogleTest cases covering sandbox configuration/CLI/environment loading, opt-in no-op behavior, and in-child enforcement of allowed file/netlink calls versus denied `AF_INET` sockets and `execve`.
- Documentation updates in `README.md` and `docs/ARCHITECTURE.md`.

### Changed

- Live modes now set `PR_SET_NO_NEW_PRIVS` before worker threads start, then install the filter after privileged handles, privilege drop, and thread startup are complete. No `clone3()` call is needed after activation.
- Sandbox state is reported by `--dry-run`; enabling it is fatal if the kernel/libseccomp cannot install the filter.
- Sandbox settings are startup-only and are not changed by `SIGHUP` reload.
- Expected test count increased from 75 to 78.

### Non-goals

- No TX, injection, replay generation, deauthentication generation, credential cracking, or payload parsing was added.
- The sandbox is a syscall filter, not a path allowlist; privilege drop and file permissions remain separate controls.
- Scenario generation, dashboard, and packaging remain future phases.

## Phase 2B - 2026-11-28

Local, passive SQLite alert history with query/export. No offensive capability was added.

### Added

- Opt-in SQLite alert history (`history.enabled`, `history.max_rows`, `--history`, `--history-max-rows`, `--db`, `NEWA_HISTORY`, `NEWA_HISTORY_MAX_ROWS`, `NEWA_DB`). The `database:` YAML key is now functional instead of reserved.
- `query` subcommand with combinable `--rule`, `--severity`, `--bssid`, `--ssid`, `--since`, `--until`, and `--limit` filters, plus `--json`, `--count`, and `--output` export modes.
- `SqliteHistory`/`SqliteSink` with a versioned `history_schema = 1` layout, parameterized SQL, read-only query mode, and bounded oldest-first pruning.
- Database files created with mode `0600`, including WAL/SHM companions, and chowned before privilege drop when configured.
- 10 new GoogleTest cases covering insert/query round trips, filters, counts, pruning, read-only and schema-error handling, bounded sinks, config/environment loading, and query CLI parsing.
- Documentation updates in `README.md`, `docs/ARCHITECTURE.md`, and `docs/SCHEMA.md`.

### Changed

- History is disabled by default; a configured `database:` path alone does not enable writing.
- `--db` sets the path and enables history; `--history` enables the configured path.
- Alert sinks now include the SQLite sink in `monitor` and `replay` when enabled.
- `--dry-run` output reports history state, path, and row ceiling.
- Expected test count increased from 65 to 75.

### Non-goals

- No TX, injection, replay generation, deauthentication generation, credential cracking, or payload parsing was added.
- The database stores only existing `Alert` fields: no frame payloads, credentials, or data contents.
- Seccomp sandboxing, dashboard, and packaging remain future phases.

## Phase 2A - 2026-11-28

Hardening of the passive Phase 1 detector core. No offensive capability was added.

### Added

- Per-rule override files with validated `enabled`, `severity`, `confidence`, and `threshold` values. `config/rules.example.yaml` documents every accepted rule and threshold.
- Explainable 0..100 `trust_score` derived only from passive observations and the learned baseline. The factor breakdown is appended to `explanation`; the alert schema remains `"1.0"`.
- Opt-in bounded pcap evidence ring. Evidence artefacts are referenced by the existing `evidence_ref` field using deterministic `newa-<alert-id>-<sequence>.pcap` filenames.
- Client MAC pseudonymization by default for alert `src`/`dst`. BSSIDs and group addresses remain readable.
- New CLI flags: `--json-log`, `--raw-macs`, `--min-severity`, `--rules`, `--evidence`, `--evidence-dir`.
- New environment variables: `NEWA_CONFIG`, `NEWA_RULES`, `NEWA_MIN_SEVERITY`, `NEWA_RAW_MACS`, `NEWA_EVIDENCE`.
- YAML auto-discovery: `$NEWA_CONFIG`, `/etc/notevilwifianymore/config.yaml`, then `./config.yaml`. The selected source is logged.
- `SIGHUP` reload in `monitor` mode with validate-before-swap semantics.
- Documentation: `docs/ARCHITECTURE.md`, `docs/SCHEMA.md`, and this changelog.
- 12 new GoogleTest cases covering rules, overrides, configuration precedence, mode validation, privacy, trust, evidence, enrichment, and stderr output routing.

### Changed

- CLI > environment > YAML > defaults precedence is now explicit and applies to all new settings.
- `--json-log` writes JSONL to stdout and routes banner, human console output, and logs to stderr.
- `replay` no longer requires `-i`; validation uses a temporary `offline-replay` interface name.
- All detector and alert limits are now read from YAML and validated.
- `alerts.minimum_severity` is a real severity floor; severity parsing is case-insensitive.
- Rule thresholds are mapped from rule IDs: `ET-005`, `ET-006`, `ET-008`, `DA-001`, and `DA-004`.
- Evidence settings use `evidence.enabled`, `evidence.directory`, `evidence.frame_capacity`, `evidence.max_alerts`, and `evidence.max_bytes`; legacy `evidence_dir` remains a directory alias.
- Golden alerts were refreshed intentionally to reflect pseudonyms, real trust scores, and empty evidence references.
- Expected test count increased from 53 to 65.

### Fixed

- `--json-log`, `--raw-macs`, and `--min-severity` are connected to the runtime instead of being parsed only.
- Config auto-discovery no longer requires an explicit `-c`.
- `baseline-diff` validation no longer demands a capture interface.
- Runtime reload no longer swaps in a partially built configuration when validation fails.
- Evidence ring bookkeeping no longer depends on deque insertion order for its last-interface hint.

### Non-goals

- No TX, injection, replay generation, deauthentication generation, credential cracking, or payload parsing was added.
- SQLite persistence/querying, seccomp sandboxing, dashboard, and packaging remain future phases.

## Phase 1 - 2026-11-28

Initial defensive core: strict C++17 build, radiotap/802.11/IE parsers, passive multi-interface capture, `nl80211` channel control, baseline learning and diff, 13 ET/DA detectors, dedup/cooldown/rate limiting, console and JSONL output, CLI subcommands, and a 53-test GoogleTest suite with a golden pcap replay.
