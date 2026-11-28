# notEvilWifianymore

[![CI](https://github.com/dolukadehiterstut/notEvilWifianymore/actions/workflows/ci.yml/badge.svg)](https://github.com/dolukadehiterstut/notEvilWifianymore/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dolukadehiterstut/notEvilWifianymore?include_prereleases)](https://github.com/dolukadehiterstut/notEvilWifianymore/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Radio: passive only](https://img.shields.io/badge/radio-passive%20only-green.svg)](#what-this-is-and-is-not)

**A strictly passive 802.11 wireless intrusion detection system (WIDS) for people who want to know when someone is impersonating, jamming, or cloning their Wi-Fi — without ever becoming a transmitter themselves.**

`notEvilWifianymore` listens to the air, learns what your own access points normally look like, and raises alerts when observed frames contradict that baseline. It is a defensive observer: **no injection, no replay, no deauthentication, no credential cracking, no TX of any kind.**

> **Legal and ethical use:** only monitor networks you own or are explicitly authorised to observe. Radio law varies by country; passive listening is usually treated differently from active scanning, but you are responsible for complying with local rules.

- Repository: <https://github.com/dolukadehiterstut/notEvilWifianymore.git>
- Binary / CLI: `notevilwifianymore`
- Version: `0.1.0` (feature phase 2C; delivery phase 3A)
- Language: C++17
- Alert schema: `1.0`
- History schema: `1`
- Default baseline path: `/etc/notevilwifianymore/baseline.json`

---

## Table of contents

- [What this is (and is not)](#what-this-is-and-is-not)
- [Status](#status)
- [Quick start for standard users](#quick-start-for-standard-users)
- [Build from source](#build-from-source)
- [Command-line reference](#command-line-reference)
- [Configuration](#configuration)
- [Environment variables](#environment-variables)
- [Sandbox](#sandbox)
- [Baselines](#baselines)
- [Alerts and JSONL output](#alerts-and-jsonl-output)
- [Alert history and query](#alert-history-and-query)
- [Detection rules](#detection-rules)
- [Architecture for geeks](#architecture-for-geeks)
- [Parser coverage](#parser-coverage)
- [Privacy and data handling](#privacy-and-data-handling)
- [Operations / service example](#operations--service-example)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Roadmap](#roadmap)
- [Naming conventions](#naming-conventions)
- [License](#license)
- [Project policies](#project-policies)
- [Contributing](#contributing)

---

## What this is (and is not)

### It does

- Put a Wi-Fi adapter into **monitor mode** and sniff frames passively.
- Parse radiotap metadata, 802.11 frame headers, management frames, and information elements (IEs).
- Learn a **baseline** of your own APs: BSSIDs, SSIDs, channels, security posture, beacon fingerprints, RSSI range, and TSF clock behaviour.
- Detect evil twins, KARMA/MANA behaviour, beacon floods, BSSID cloning, and deauthentication/disassociation abuse.
- Emit human-readable console alerts and versioned **JSON Lines** records.
- Score per-AP trust from passive observations and explain each score inside the alert.
- Optionally retain a small, bounded pcap evidence ring and reference an artefact from an alert.
- Optionally persist emitted alerts to a local SQLite history database and query/export them later.
- Reload detector, alert, privacy, rule, and evidence settings on `SIGHUP` after validating them.
- Optionally drop root privileges after opening capture and channel-control handles.
- Optionally install a restrictive `libseccomp` syscall sandbox after all privileged setup is complete.

### It does not

- Send **any** 802.11 frame. There is no TX path in the codebase.
- Inject, replay, forge deauthentication frames, or run crackers.
- Decode or store data-payload contents such as credentials.
- Scan by probing; it does not transmit probe requests.
- Provide a dashboard or packagers yet — those are later phases.
- Decode or store data-payload contents. The optional evidence pcap contains raw captured bytes, but no payload parser or credential decoder exists.

### Why "listen-only" matters

An evil-twin or deauth detector must observe frames; it does not need to transmit. Keeping the tool receive-only reduces both legal risk and the chance that the sensor itself becomes the thing an incident responder has to explain. Channel hopping changes the **local receive frequency** via `nl80211`; it does not put frames on the air.

---

## Status

Phase 3A wraps the complete passive Phase 1/2A/2B/2C core in CI and release automation. Runtime behavior is unchanged from Phase 2C:

| Area | Included now |
|---|---|
| Build | CMake >= 3.16, presets, strict warnings (`-Wall -Wextra -Wpedantic -Wconversion -Werror`) |
| Parsers | Radiotap, 802.11 management/control/data classification, IE/security parsing |
| Capture | libpcap multi-interface capture, bounded SPSC rings |
| Radio tuning | libnl-3/genl `nl80211` channel hopper with optional adaptive dwell |
| Learning | Baseline learner, JSON save/load, baseline diff |
| Detection | ET-001..ET-008 and DA-001..DA-005 |
| Alerting | Per-rule enable/severity/confidence/threshold overrides, dedup, cooldown, global rate limit, real minimum severity |
| Trust | Explainable 0..100 per-AP score appended to each alert explanation |
| Privacy | Salted client pseudonyms by default; BSSIDs and group addresses stay readable |
| Evidence | Opt-in bounded pcap ring with deterministic `newa-<alert-id>-<sequence>.pcap` references |
| History | Opt-in SQLite alert store (schema `1`), `0600` permissions, bounded retention, parameterized queries |
| Sandbox | Opt-in libseccomp allowlist; default `EPERM`, `PR_SET_NO_NEW_PRIVS`, `TSYNC` across worker threads |
| Configuration | Auto-discovery, CLI > env > YAML precedence, per-mode validation, validated `SIGHUP` reload |
| Output | Console view (stderr with JSONL stdout) + JSON Lines file/stdout + SQLite query/export |
| CLI | `learn`, `monitor`, `replay`, `baseline-diff`, `query`, `--db`, `--history`, `--history-max-rows`, `--sandbox`, `--dry-run`, `--json-log`, `--raw-macs`, `--min-severity`, `--rules`, `--evidence` |
| Delivery | GitHub Actions CI matrix, sanitizers, coverage, sandboxed CLI smoke checks, tag-driven releases |
| Policies | `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and PR templates |
| Docs | `docs/ARCHITECTURE.md`, `docs/SCHEMA.md`, `docs/RELEASING.md`, `config/rules.example.yaml`, `CHANGELOG.md` |
| Tests | GoogleTest suite (78 tests) plus a real pcap golden replay |

Not included yet: scenario generator, dashboard, and packaging.

The alert JSON schema remains `1.0`; Phase 2A filled existing `trust_score` and `evidence_ref` fields instead of adding new ones. The SQLite database has its own `history_schema = 1` metadata key and stores only those same alert fields — no frame payloads or credentials.

---

## Quick start for standard users

These commands assume a Linux machine with a Wi-Fi adapter that supports monitor mode and a normal `sudo` prompt. Use a dedicated adapter if possible; the sensor will hop channels and will not be suitable for ordinary connectivity while running.

### 1. Put your adapter into monitor mode

Using `iw` (replace `wlan0` with your interface name):

```bash
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
```

Verify:

```bash
iw dev wlan0 info
```

You should see `type monitor`.

### 2. Learn your own network

Pick one or more SSIDs you own. The learning window should cover normal AP behaviour, including channel changes and reboots if relevant.

```bash
sudo mkdir -p /etc/notevilwifianymore

sudo ./build/Release/notevilwifianymore learn \
  -i wlan0 \
  --minutes 10 \
  --ssid 'Home' \
  --baseline /etc/notevilwifianymore/baseline.json
```

Repeat `--ssid` for multiple networks. Omit `--ssid` to learn every SSID heard during the window.

### 3. Monitor passively

```bash
sudo ./build/Release/notevilwifianymore monitor \
  -i wlan0 \
  --baseline /etc/notevilwifianymore/baseline.json
```

Press `Ctrl+C` to stop. The console refreshes roughly every five seconds and prints alerts immediately.

### 4. Keep machine-readable alerts

Use the CLI, an environment variable, or YAML; the JSONL path can be a file or `-` for stdout:

```bash
sudo ./build/Release/notevilwifianymore monitor -i wlan0 --json-log
```

```bash
NEWA_JSON_LOG=/var/log/notevilwifianymore/alerts.jsonl \
  sudo ./build/Release/notevilwifianymore monitor -i wlan0
```

Or in YAML:

```yaml
json_log: /var/log/notevilwifianymore/alerts.jsonl
```

> `--json-log` is a flag: it sets the JSONL destination to `-`. When stdout carries JSONL, the banner, human console output, and spdlog messages all go to stderr, so stdout stays machine-parseable. Use a file path in YAML or `NEWA_JSON_LOG` if you prefer alerts on disk.

### 5. Compare two baselines

```bash
./build/Release/notevilwifianymore baseline-diff \
  --left /etc/notevilwifianymore/baseline.old.json \
  --right /etc/notevilwifianymore/baseline.json
```

Output lines are `ADDED`, `REMOVED`, or `CHANGED`, followed by a summary.

### 6. Persist alerts and query history

History is off by default. Enable it explicitly with `--db` (which also enables it) or `--history` plus a configured `database:` path:

```bash
sudo ./build/Release/notevilwifianymore monitor -i wlan0 \
  --db /var/lib/notevilwifianymore/history.sqlite --history-max-rows 100000
```

Later, query the same file without touching the radio:

```bash
./build/Release/notevilwifianymore query \
  --db /var/lib/notevilwifianymore/history.sqlite \
  --severity HIGH --since 1700000000000 --limit 50 --json
```

See [Alert history and query](#alert-history-and-query) for filters, export, and retention details.

---

## Build from source

### Requirements

| Dependency | Purpose | Notes |
|---|---|---|
| CMake >= 3.16 | Build system | Presets require >= 3.21 |
| Ninja | Recommended generator | Not strictly required |
| C++17 compiler | GCC/Clang | Built and tested with GCC 16 |
| pkg-config | Locates system libraries | Required |
| libpcap | Capture / offline replay | `libpcap-dev` |
| libnl-3, libnl-genl-3 | `nl80211` channel control | `libnl-3-dev`, `libnl-genl-3-dev` |
| nlohmann/json | Baseline and alert JSON | Found on system or fetched v3.11.3 |
| spdlog | Logging | Found on system or fetched v1.14.1 |
| CLI11 | Command line parsing | Found on system or fetched v2.4.2 |
| yaml-cpp | Configuration parsing | Found on system or fetched 0.8.0 |
| SQLite3 | Optional alert history and query | `libsqlite3-dev`; required by CMake via `find_package(SQLite3 REQUIRED)` |
| libseccomp | Opt-in syscall sandbox | `libseccomp-dev`; required by CMake via `pkg_check_modules(... REQUIRED libseccomp)` |
| GoogleTest | Tests | Found on system or fetched v1.14.0 |

Debian/Ubuntu example:

```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build pkg-config \
  libpcap-dev libnl-3-dev libnl-genl-3-dev libyaml-cpp-dev nlohmann-json3-dev libsqlite3-dev libseccomp-dev
```

Fedora example:

```bash
sudo dnf install -y gcc-c++ cmake ninja-build pkgconf-pkg-config \
  libpcap-devel libnl3-devel yaml-cpp-devel json-devel sqlite-devel libseccomp-devel
```

spdlog, CLI11, and GoogleTest are downloaded automatically when not found. The build also applies a small compatibility patch to yaml-cpp 0.8.0 for newer CMake/GCC toolchains.

### Configure and build

With presets:

```bash
git clone https://github.com/dolukadehiterstut/notEvilWifianymore.git
cd notEvilWifianymore

cmake --preset Release
cmake --build --preset Release
ctest --preset Release --output-on-failure
```

Without presets:

```bash
cmake -S . -B build/Release -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DNEWA_BUILD_TESTS=ON

cmake --build build/Release -j "$(nproc)"
ctest --test-dir build/Release --output-on-failure
```

The binary is written to `build/Release/notevilwifianymore`. CI runs these same commands across compilers and build types; see [docs/RELEASING.md](docs/RELEASING.md) for the complete workflow and release process.

### Sanitizer and coverage presets

```bash
cmake --preset ASan && cmake --build --preset ASan && ctest --preset ASan
cmake --preset UBSan && cmake --build --preset UBSan && ctest --preset UBSan
cmake --preset TSan && cmake --build --preset TSan && ctest --preset TSan
cmake --preset Coverage && cmake --build --preset Coverage && ctest --preset Coverage
```

Or use the CMake options directly: `NEWA_ENABLE_ASAN`, `NEWA_ENABLE_UBSAN`, `NEWA_ENABLE_TSAN`, `NEWA_ENABLE_COVERAGE`.

---

## Command-line reference

```text
notevilwifianymore <subcommand> [options]
```

Available subcommands:

| Subcommand | Purpose |
|---|---|
| `learn` | Learn a baseline from passively observed beacons/probe responses |
| `monitor` | Live passive detection; the main operating mode |
| `replay` | Deterministic offline analysis of a `.pcap`/`.pcapng` capture |
| `baseline-diff` | Compare two baseline JSON files |
| `query` | Query or export alerts from the SQLite history database |

`--version` works anywhere. `--help-all` shows help for every subcommand.

### Common options

These are accepted by `learn`, `monitor`, `replay`, `baseline-diff`, and `query`.

| Option | Meaning |
|---|---|
| `-i, --interface IFACE` | Capture interface; repeatable. Monitor mode required for live modes. |
| `-c, --config PATH` | YAML configuration file. Overrides auto-discovery. |
| `--baseline PATH` | Baseline JSON path; overrides config/env. |
| `--channels MHz` | Capture frequency in MHz; repeatable. Overrides YAML list. |
| `--band BAND` | `2.4`, `5`, `6`, or `all`. |
| `--dwell-ms N` | Channel dwell time, 10..5000 ms. Default 250. |
| `--lock-channel` | Do not hop; stay on the current/selected channel. |
| `--adaptive-dwell` | Stay longer on busy channels, capped at 1200 ms in the hopper. |
| `--json-log` | Write versioned JSON Lines alerts to stdout; other output moves to stderr. |
| `--raw-macs` | Show raw client MACs in alerts; off by default. |
| `--min-severity LEVEL` | Emit only `INFO`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` and above. |
| `--rules PATH` | YAML per-rule enable/severity/confidence/threshold overrides. |
| `--evidence` | Enable the bounded pcap evidence ring. |
| `--evidence-dir DIR` | Set evidence directory and enable evidence capture. |
| `--syslog` | Also send log messages to syslog under `notevilwifianymore`. |
| `--db PATH` | SQLite history path; overrides `database:` and enables history. |
| `--history` | Enable persistence to the configured `database:` path (or `--db`). |
| `--history-max-rows N` | Maximum retained alert rows; oldest rows are pruned. Must be greater than zero. |
| `--sandbox` | Install the opt-in libseccomp syscall sandbox before processing starts. |
| `-v, --verbose` | Increase log verbosity; repeatable. |
| `-q, --quiet` | Reduce log verbosity to warnings and errors. |
| `--dry-run` | Validate configuration and exit; opens no interfaces. |

### Subcommand-specific options

| Subcommand | Option | Meaning |
|---|---|---|
| `learn` | `--minutes N` | Learning window in minutes. Default 5. |
| `learn` | `--ssid SSID` | Only learn this SSID; repeatable. Empty means learn all. |
| `replay` | `-r, --read PATH` | Capture file to analyse. Required. |
| `baseline-diff` | `--left PATH` | First baseline JSON. Required. |
| `baseline-diff` | `--right PATH` | Second baseline JSON. Required. |
| `query` | `--rule ID` | Only this rule ID; repeatable. |
| `query` | `--severity LEVEL` | Only this severity. |
| `query` | `--bssid MAC` | Only this BSSID. |
| `query` | `--ssid SSID` | Only this SSID. |
| `query` | `--since MS` | Alerts at or after Unix milliseconds. |
| `query` | `--until MS` | Alerts at or before Unix milliseconds. |
| `query` | `--limit N` | Maximum alerts returned. Default 100. |
| `query` | `--output PATH` | Write results to a file, or `-` for stdout. |
| `query` | `--json` | Emit versioned JSON Lines records. |
| `query` | `--count` | Print only the number of matching alerts. |

`--json` and `--count` cannot be combined. Query results are ordered newest first by timestamp and alert ID.

Replay supports radiotap link type `127` and raw 802.11 link type `105`. Packets larger than 4096 bytes are skipped.

`replay` does not require `-i/--interface`; validation uses a temporary `offline-replay` interface name internally.

### Examples

Validate a configuration without touching the radio:

```bash
./build/Release/notevilwifianymore monitor -i wlan0 -c config.yaml --dry-run
```

Lock to one channel:

```bash
sudo ./build/Release/notevilwifianymore monitor -i wlan0 --channels 2437 --lock-channel
```

Hop only 5 GHz channels, slowly:

```bash
sudo ./build/Release/notevilwifianymore monitor -i wlan0 --band 5 --dwell-ms 500
```

Analyse an offline capture:

```bash
./build/Release/notevilwifianymore replay \
  -r /tmp/capture.pcapng \
  --baseline /etc/notevilwifianymore/baseline.json
```

Enable history during replay:

```bash
./build/Release/notevilwifianymore replay \
  -r /tmp/capture.pcapng \
  --baseline /etc/notevilwifianymore/baseline.json \
  --db /tmp/alerts.sqlite --history-max-rows 10000
```

Export the last 100 high/critical alerts as JSONL:

```bash
./build/Release/notevilwifianymore query \
  --db /tmp/alerts.sqlite --limit 100 --severity HIGH --json \
  --output /tmp/high-alerts.jsonl
```

---

## Configuration

Configuration is YAML. When no `-c/--config` is supplied, the first existing file in this order is used:

1. `$NEWA_CONFIG` (when it points to a regular file)
2. `/etc/notevilwifianymore/config.yaml`
3. `./config.yaml`

If none exists, built-in defaults are used. The selected source is logged at startup and appears in `--dry-run` output.

Precedence is **CLI > environment > YAML > built-in defaults**. CLI values are held separately during YAML loading so an explicit flag cannot be overwritten by a config file.

### Complete annotated example

```yaml
# /etc/notevilwifianymore/config.yaml

# Interfaces used by learn/monitor. Repeat with -i on the CLI if preferred.
interfaces:
  - wlan0

# Baseline learned by the `learn` subcommand.
baseline: /etc/notevilwifianymore/baseline.json

# Local SQLite alert history path. The path alone does not enable history.
database: /var/lib/notevilwifianymore/history.sqlite

# Alert history is off by default. Enable with this key, --history, or --db.
# Only the already-defined Alert fields are stored; no payloads or credentials.
history:
  enabled: false
  max_rows: 100000

# Seccomp is off by default. Enable with this key, --sandbox, or NEWA_SANDBOX.
# The profile is fixed and startup-only; SIGHUP reload does not change it.
sandbox:
  enabled: false

# JSON Lines alert destination. Use "-" for stdout.
json_log: /var/log/notevilwifianymore/alerts.jsonl

# Optional spdlog file. Empty means no file sink.
log_file: /var/log/notevilwifianymore/notevilwifianymore.log

# Per-rule overrides; see config/rules.example.yaml.
rules_file: /etc/notevilwifianymore/rules.yaml

# Empty means learn every SSID heard.
learn_ssids:
  - Home

# Salt for derived client pseudonyms. Change this per deployment.
client_salt: notevilwifianymore

privacy:
  # false: client MACs are salted pseudonyms; true: raw client MACs in alerts.
  raw_macs: false

# Evidence is off by default. When enabled, each alert may reference a small pcap
# containing raw captured frames from the bounded per-interface ring.
evidence:
  enabled: false
  directory: /var/lib/notevilwifianymore/evidence
  frame_capacity: 64
  max_alerts: 200
  max_bytes: 67108864

capture:
  # all, 2.4, 5, or 6.
  band: all

  # Explicit frequencies in MHz. Empty means derive from band.
  # Example: [2412, 2437, 2462, 5180, 5745]
  channels: []

  # Dwell time per channel in milliseconds (10..5000).
  dwell_ms: 250

  # Stay longer where frames are busy, up to 1200 ms.
  adaptive_dwell: false

  # Do not hop channels.
  lock_channel: false

detectors:
  # ET-006: distinct SSIDs answered by one BSSID.
  karma_ssid_threshold: 6
  karma_window_ms: 10000

  # ET-008: unique BSSIDs/SSIDs in a window.
  beacon_flood_bssids: 40
  beacon_flood_ssids: 40
  beacon_flood_window_ms: 2000

  # ET-007: dBm advantage of a new same-SSID AP.
  rssi_delta_threshold: 12

  # ET-005: sequence discontinuity tolerance and correlation window.
  sequence_backstep_threshold: 32
  sequence_anomaly_count: 4
  sequence_window_ms: 5000

  # DA-001/DA-004: deauth rate and window.
  deauth_rate_threshold: 6
  deauth_window_ms: 1000
  deauth_burst_threshold: 8
  correlation_window_ms: 10000

  # Hard memory caps for detector state.
  maximum_tracked_entries: 4096
  prune_batch: 512

alerts:
  # Suppress identical rule+BSSID+SSID+src+dst alerts inside this window.
  dedup_window_ms: 5000

  # Minimum spacing between alerts from the same rule.
  rule_cooldown_ms: 2000

  # Hard ceiling for emitted alerts per minute. Zero disables the rate limit.
  global_rate_per_minute: 120

  # Real severity floor: INFO, LOW, MEDIUM, HIGH or CRITICAL.
  minimum_severity: INFO

  # Dedup-state memory cap.
  maximum_tracked_keys: 4096
```

All detector and alert limits are now read from YAML; none are compiled-only.

### Validation rules

`--dry-run` and normal startup reject configurations where:

- No interface is configured (except for `baseline-diff`; replay uses a temporary `offline-replay` name).
- The baseline path is empty.
- `capture.dwell_ms` is outside `10..5000`.
- Deauth, evil-twin, sequence, or state-limit thresholds are zero.
- `detectors.prune_batch` exceeds `detectors.maximum_tracked_entries`.
- `alerts.maximum_tracked_keys` is zero.
- Evidence is enabled but its directory is empty or any evidence cap is zero.
- History is enabled but the database path is empty or `history.max_rows` is zero.
- `alerts.minimum_severity` or a rule severity is not a recognised severity name.
- A rules file contains an unknown rule ID, an unsupported threshold, or a value outside its documented range.

`--dwell-ms` is validated as `10..5000` during CLI parsing as well as final validation.

In `monitor` mode, `SIGHUP` reloads the effective configuration using the same startup path. The new config is fully validated and built before it replaces live detector, alert, privacy, rule, and evidence state; a rejected reload logs an error and leaves the running pipeline unchanged. Interface lists, capture handles, hopper settings, JSONL sinks, and the SQLite history sink (including its path and `max_rows`) are not changed by a reload; restart the process to change history settings.

---

## Environment variables

Environment overrides are applied **after** YAML loading and **before** explicit CLI overrides. `NEWA_CONFIG` is different: it selects the YAML file during auto-discovery and is itself superseded by `-c/--config`.

| Variable | Overrides | Purpose |
|---|---|---|
| `NEWA_CONFIG` | config discovery | First config file candidate |
| `NEWA_BASELINE` | `baseline:` | Baseline JSON path |
| `NEWA_DB` | `database:` | SQLite history path; also enables history |
| `NEWA_JSON_LOG` | `json_log:` | JSONL destination; `-` means stdout |
| `NEWA_MIN_SEVERITY` | `alerts.minimum_severity:` | Alert severity floor |
| `NEWA_RULES` | `rules_file:` | Per-rule override YAML path |
| `NEWA_RAW_MACS` | `privacy.raw_macs:` | Set to `1`/`true`/`yes`/`on` for raw client MACs |
| `NEWA_EVIDENCE` | `evidence.enabled:` | Set to `1`/`true`/`yes`/`on` to enable evidence |
| `NEWA_EVIDENCE_DIR` | `evidence.directory:` | Evidence directory |
| `NEWA_HISTORY` | `history.enabled:` | Set to `1`/`true`/`yes`/`on` to enable SQLite history |
| `NEWA_HISTORY_MAX_ROWS` | `history.max_rows:` | Maximum retained alert rows |
| `NEWA_SANDBOX` | `sandbox.enabled:` | Set to `1`/`true`/`yes`/`on` to enable the syscall sandbox |
| `NEWA_LOG_FILE` | `log_file:` | spdlog file sink |
| `NEWA_CLIENT_SALT` | `client_salt:` | Salt for derived client pseudonyms |
| `NEWA_DROP_UID` | — | Opt-in privilege drop UID |
| `NEWA_DROP_GID` | — | Opt-in privilege drop GID |

Privilege drop happens only when **both** `NEWA_DROP_UID` and `NEWA_DROP_GID` are set to numeric values. Capture handles and channel-control state are opened before the drop. If the process is not root, requesting a drop is an error.

Example:

```bash
sudo env NEWA_DROP_UID=1000 NEWA_DROP_GID=1000 \
  ./build/Release/notevilwifianymore monitor -i wlan0
```

---

## Sandbox

The libseccomp sandbox is **off by default**. Enable it with `--sandbox`, `NEWA_SANDBOX=1`, or `sandbox.enabled: true`. Precedence is CLI > environment > YAML, as with other settings. There are no tunable profile knobs: the profile is fixed so operators do not accidentally allow dangerous syscalls.

```bash
sudo NEWA_DROP_UID=1000 NEWA_DROP_GID=1000 NEWA_SANDBOX=1 \
  ./build/Release/notevilwifianymore monitor -i wlan0
```

### What the profile does

- Sets `PR_SET_NO_NEW_PRIVS` before worker threads start, so no later `execve` can regain privileges and `TSYNC` can apply the filter to every thread.
- Installs after pcap/netlink handles are opened, after optional privilege drop, and after all worker threads exist. This avoids needing `clone3()` after the filter is active.
- Applies an allowlist with `TSYNC`. Denied syscalls return `EPERM` rather than killing the process, so failures are visible in logs and counters.
- Allows file reads/writes, SQLite WAL/SHM I/O, evidence writes, baseline saves, query output, signal handling, scheduling/futex operations, syslog (`AF_UNIX`), generic netlink sockets, and I/O on already-open pcap/netlink descriptors.
- Denies process execution (`execve`/`execveat`), `fork`/unrestricted `clone`, `clone3`, `ptrace`, BPF/perf interfaces, and creation of new `AF_INET`/`AF_INET6` sockets. `clone()` is allowed only with `CLONE_THREAD`.

### Operational notes

- If sandbox installation fails on an explicitly enabled run, the process exits with an error; it does not silently continue unsandboxed.
- The sandbox is a syscall filter, not a path allowlist. Combine it with `NEWA_DROP_UID`/`NEWA_DROP_GID`, restricted file permissions, and a service manager unit for defence in depth.
- Sandbox state is startup-only. `SIGHUP` reload will not install, remove, or alter the filter; restart the process to change it.
- `--dry-run` reports `sandbox: on|off` and does not install the filter.
- The build requires `libseccomp` development headers even when the sandbox is disabled at runtime.

---

## Baselines

A baseline is versioned JSON containing one entry per learned AP:

```json
{
  "schema_version": "1.0",
  "generated_at": "2026-01-01T12:00:00.000Z",
  "access_points": [
    {
      "bssid": "aa:bb:cc:dd:ee:ff",
      "ssid": "Home",
      "frequencies_mhz": [2437],
      "channels": [6],
      "security": "WPA2",
      "fingerprint": 123456789,
      "features": {},
      "rssi_min": -71,
      "rssi_max": -38,
      "beacons": 940,
      "clock": {
        "slope_us_per_second": 1000123.0,
        "intercept_us": 0.0,
        "samples": 42
      },
      "mobility_domain": "",
      "vendor_ouis": [],
      "hidden": false,
      "pmf_capable": true,
      "pmf_required": false
    }
  ]
}
```

What is learned:

- BSSID and SSID, including hidden-SSID detection from probe responses.
- Frequencies/channels where the AP was heard.
- Security mode: `open`, `WPA`, `WPA2`, `WPA3`, `WPA2/WPA3`, `OWE`, or `unknown`.
- A fingerprint of IE IDs, rates, HT/VHT/HE capabilities, vendor OUIs, DS channel, mobility domain, and capability bits.
- RSSI min/max and beacon count.
- A robust TSF clock slope estimate in microseconds of TSF per wall-clock second. A normal AP is close to `1000000`; the field is kept in physical units rather than normalised.

`BaselineView` indexes the same data by BSSID, SSID, and frequency so detectors can ask questions such as "do we know this SSID?" and "has this BSSID ever been heard on 5745 MHz?".

If `monitor` starts with a missing or unreadable baseline, it logs a warning and runs with an empty baseline. Detectors that depend on learned AP data will not fire until a baseline is provided.

---

## Alerts and JSONL output

Every alert is a versioned JSON object, one per line. Fields:

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | Alert schema version, currently `1.0` |
| `id` | string | Deterministic `newa-` FNV-1a identifier |
| `rule` | string | Rule ID such as `ET-001` or `DA-005` |
| `severity` | string | `INFO`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` |
| `confidence` | number | Heuristic confidence from 0.0 to 1.0 |
| `timestamp` | integer | Milliseconds since Unix epoch |
| `channel` | integer | Channel number derived from radiotap frequency |
| `band` | string | `2.4`, `5`, `6`, or `unknown` |
| `bssid` | string | Claimed/observed BSSID; group/BSSID addresses stay readable |
| `ssid` | string | Observed SSID, when available |
| `src` | string | Address 2 from the frame; client MACs are salted pseudonyms unless `--raw-macs` is set |
| `dst` | string | Address 1 from the frame; BSSIDs/group addresses readable, client MACs pseudonymized |
| `rssi_dbm` | integer | Signal strength from radiotap, or -128 |
| `trust_score` | integer | Explainable 0..100 passive trust score; `-1` only for alerts not produced by `Pipeline` |
| `explanation` | string | Human-readable reason with concrete values and appended `[trust ...]` factors |
| `evidence_ref` | string | Deterministic pcap filename when evidence is enabled and frames are available; otherwise empty |
| `recommended_action` | string | Operator guidance |

Illustrative line (ID shortened for readability):

```json
{"schema_version":"1.0","id":"newa-889e5ce3c5f4c8f8","rule":"ET-007","severity":"MEDIUM","confidence":0.68,"timestamp":1200,"channel":1,"band":"2.4","bssid":"11:22:33:44:55:66","ssid":"Home","src":"11:22:33:44:55:66","dst":"ff:ff:ff:ff:ff:ff","rssi_dbm":-30,"trust_score":33,"explanation":"New BSSID 11:22:33:44:55:66 for SSID 'Home' is 30 dBm stronger than the strongest baseline AP (-60 dBm) [trust baseline=8/30 fingerprint=0/20 security=8/15 clock=5/15 rssi=6/10 age=5/5 alerts=1/5 => 33]","evidence_ref":"","recommended_action":"Locate the transmitter physically; strong unexpected APs can overlay a legitimate network."}
```

### Alert pipeline controls

`AlertManager` applies, in order:

1. Rule enable/disable and severity/confidence overrides from the validated rule set.
2. Severity filter (`minimum_severity`, real since Phase 2A).
3. Dedup on `rule + bssid + ssid + src + dst` for `dedup_window_ms`.
4. Per-rule cooldown for `rule_cooldown_ms`.
5. Global rate limit of `global_rate_per_minute` emitted alerts per rolling minute.
6. Pipeline enrichment: trust score and explanation factors, then optional evidence artefact.
7. Sink delivery to console and/or JSONL.

Counters for generated, emitted, deduplicated, cooled-down, rate-limited, severity-filtered, rules-disabled, and rules-overridden alerts are maintained internally and reported after `replay`.

`trust_score` is an operational signal, not proof of maliciousness. The weights are baseline identity 30, fingerprint 20, security posture 15, TSF clock behaviour 15, RSSI range 10, observation age 5, and alert history 5. The factor breakdown is appended verbatim to `explanation` so an analyst can see why the number changed.

---

## Alert history and query

Phase 2B adds an optional, local-only SQLite store for emitted alerts. It is completely passive: the same `Alert` object that reaches console and JSONL sinks is written to the database. No frame payloads, evidence bytes, credentials, or data contents are stored.

### Enabling history

History is **disabled by default**. Any of the following enables it:

```bash
# --db sets the path and enables history
./build/Release/notevilwifianymore monitor -i wlan0 --db /var/lib/notevilwifianymore/history.sqlite

# --history enables the configured database: path
./build/Release/notevilwifianymore monitor -i wlan0 --history

# environment
NEWA_HISTORY=1 NEWA_DB=/var/lib/notevilwifianymore/history.sqlite \
  ./build/Release/notevilwifianymore monitor -i wlan0
```

YAML equivalent:

```yaml
database: /var/lib/notevilwifianymore/history.sqlite
history:
  enabled: true
  max_rows: 100000
```

The database file and its `-wal`/`-shm` companions are created with mode `0600`. Parent directories are created automatically. When privilege drop is configured, the database files are chowned to the target user before the drop so monitoring can keep writing. History settings are read at startup; `SIGHUP` reload does not replace the open database sink.

### Retention

`history.max_rows` (default `100000`, CLI `--history-max-rows`) bounds the alert table. Oldest rows are removed first, ordered by timestamp and row ID. Pruning runs on a bounded interval (every 64 stored alerts) so the table never grows far beyond the configured ceiling. `max_rows = 0` is rejected by validation.

### Querying and exporting

The `query` subcommand opens the database **read-only** and never starts capture:

```bash
# Human-readable, newest first (default limit 100)
./build/Release/notevilwifianymore query --db /var/lib/notevilwifianymore/history.sqlite

# Machine-readable JSON Lines on stdout
./build/Release/notevilwifianymore query --db /var/lib/notevilwifianymore/history.sqlite \
  --severity HIGH --rule DA-001 --since 1700000000000 --json

# Count only
./build/Release/notevilwifianymore query --db /var/lib/notevilwifianymore/history.sqlite --count

# Export to a file
./build/Release/notevilwifianymore query --db /var/lib/notevilwifianymore/history.sqlite \
  --output /tmp/alerts.jsonl --json
```

Filters are combinable: `--rule` (repeatable), `--severity`, `--bssid`, `--ssid`, `--since`, and `--until`. `--limit` caps the number of returned alerts; `--count` applies the same filters but ignores the limit. `--json` and `--count` are mutually exclusive.

`query --json` writes only JSON Lines records to stdout; the banner, logs, and summary go to stderr. Exported records use the unchanged alert schema `1.0`, so they are directly comparable with `json_log` output. See [docs/SCHEMA.md](docs/SCHEMA.md#sqlite-history-schema-1) for the table layout.

All filter values are bound as SQLite parameters rather than interpolated into SQL. Filter strings are treated literally, so values such as `x' OR 1=1 --` cannot alter the query.

---

## Detection rules

### Evil-twin / spoofing rules

| Rule | Description | Severity | Confidence | Key signal |
|---|---|---:|---:|---|
| `ET-001` | Unknown BSSID advertising a protected SSID | HIGH | 0.86 | SSID is in baseline, BSSID is not, security is not open/unknown |
| `ET-002` | Same SSID with different security or transition mode | HIGH / MEDIUM | 0.88 / 0.65 | WPA3 -> WPA2/Open downgrade, or unexpected WPA2/WPA3 transition |
| `ET-003` | Known BSSID on an unexpected channel | MEDIUM | 0.72 | Learned BSSID heard on a frequency not in its baseline |
| `ET-004` | Beacon fingerprint mismatch for a known BSSID | MEDIUM / HIGH | 0.70 / 0.85 | Concrete IE/rate/capability differences; 3+ changes raises severity |
| `ET-005` | Sequence-number anomaly for one BSSID | HIGH | 0.80 | Interleaved 802.11 sequence counters suggest two radios claiming one BSSID |
| `ET-006` | KARMA/MANA probe-response abuse | HIGH | 0.82 | One BSSID answers probes for many distinct SSIDs in a window |
| `ET-007` | New same-SSID AP is much stronger than baseline | MEDIUM | 0.68 | RSSI exceeds strongest learned AP by the configured delta |
| `ET-008` | Beacon flood | HIGH | 0.83 | Many unique BSSIDs or SSIDs in a short window |

### Deauthentication / disruption rules

| Rule | Description | Severity | Confidence | Key signal |
|---|---|---:|---:|---|
| `DA-001` | Deauth/disassoc rate threshold | HIGH | 0.88 | Rate per client pair or per claimed BSSID exceeds threshold |
| `DA-002` | Broadcast deauthentication/disassociation | HIGH | 0.92 | Deauth/disassoc addressed to `ff:ff:ff:ff:ff:ff` |
| `DA-003` | Deauth sequence inconsistent with beacons | HIGH | 0.78 | Sequence far from last beacon sequence for the same BSSID |
| `DA-004` | Repeated suspicious reason codes | MEDIUM | 0.70 | Suspicious codes 1-8, 15-17, 23, 24 recur per BSSID |
| `DA-005` | Deauth burst then rogue AP on same SSID | CRITICAL | 0.95 | Deauth burst followed by an unlearned AP advertising the same SSID |

`DA-005` is the highest-value Phase 1 rule: it correlates the claimed BSSID in deauth frames with learned APs for the SSID seen afterwards, because management deauth frames do not carry an SSID IE.

### Tuning advice

- Start with defaults; tune only after observing your own environment for a full learning window.
- Increase `beacon_flood_bssids/ssids` in dense apartment blocks or event venues.
- Increase `karma_ssid_threshold` if you run a mesh/hotspot that legitimately answers many SSIDs.
- Increase `rssi_delta_threshold` if your baseline was learned from a distant sensor but monitoring happens nearby.
- Keep `deauth_rate_threshold` low on networks where client connectivity is critical.
- Re-learn a baseline after legitimate AP firmware upgrades, channel plans, or security changes; otherwise `ET-004` will correctly tell you something changed.

### Rule overrides

Pass `--rules PATH`, set `rules_file:` in YAML, or set `NEWA_RULES`. A validated rules file may use either a top-level `rules:` mapping or a root mapping keyed directly by rule ID. Unknown IDs, invalid severities, confidence outside `0.0..1.0`, and unsupported or out-of-range thresholds are rejected at startup and on reload.

| Field | Applies to | Meaning |
|---|---|---|
| `enabled` | All 13 rules | `false` suppresses the rule before severity filtering |
| `severity` | All 13 rules | Case-insensitive `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `confidence` | All 13 rules | Numeric `0.0..1.0` replacement |
| `threshold` | `ET-005`, `ET-006`, `ET-008`, `DA-001`, `DA-004` | Detector threshold mapped from the rule ID |

Threshold mapping:

| Rule | YAML key | Accepted range |
|---|---|---:|
| `ET-005` | `sequence_backstep_threshold` | 1..65535 |
| `ET-006` | `karma_ssid_threshold` | 1..1000 |
| `ET-008` | `beacon_flood_bssids` | 1..10000 |
| `DA-001` | `deauth_rate_threshold` | 1..10000 |
| `DA-004` | `deauth_burst_threshold` | 1..10000 |

See [`config/rules.example.yaml`](config/rules.example.yaml) for a complete, validated example.

---

## Architecture for geeks

### Data flow

```text
Wi-Fi adapter(s) in monitor mode
        |
        | libpcap RX only
        v
CaptureManager threads  ──> SpscRing<RawPacket> (2048 slots each)
        |                         |
        |                         v
ChannelHopper thread        parse_frame()
(nl80211 SET_WIPHY)              |
        |                         v
        |                  Frame { radio, dot11, ies, kind }
        |                         |
        +------------------------> Pipeline::process()
                                     |
                   +-----------------+-----------------+
                   |                                   |
            BaselineView                        DetectorContext
            (BSSID/SSID/freq)                    (13 detectors)
                   |                                   |
                   +-----------------+-----------------+
                                     v
                                AlertManager
             (rules / severity / dedup / cooldown / rate limit)
                                     |
                                     v
                         Pipeline::enrich()
                    (trust score + optional pcap artefact)
                                     v
                         AlertSinkAdapter -> IOutput
                              |                 |
                         ConsoleOutput      JsonlOutput
```

`make_frame_event()` pseudonymizes client addresses before detectors see the frame; BSSIDs and group addresses remain readable. The optional `EvidenceRing` records the original captured bytes separately, before parsing, only while evidence is enabled.

### Threading and memory

- One pcap reader thread per configured interface.
- One analysis thread pops packets from bounded single-producer/single-consumer rings.
- One hopper thread tunes frequencies with `nl80211`.
- Packets are fixed 4096-byte slots; the default ring capacity is 2048, about 8 MiB per interface.
- Detector state is pruned on tick and capped; alert dedup state is capped and evicts oldest keys.
- No allocation occurs in the SPSC push/pop hot path itself.
- Evidence is a separate opt-in per-interface ring: 64 frames by default and at most 200 pcap files / 64 MiB total. It never parses payloads or synthesizes frames.
- `SIGHUP` builds replacement rule, evidence, detector, and configuration objects before swapping them into the live pipeline, so allocation failure or validation failure leaves the previous state active.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for decisions, invariants, and threat-model notes.

### Privilege model

1. Process starts with enough privilege to open pcap handles and resolve/set nl80211 channels.
2. If sandboxing is requested, `PR_SET_NO_NEW_PRIVS` is set before any worker thread is created.
3. Capture and hopper handles are opened, and worker threads start.
4. If `NEWA_DROP_UID` and `NEWA_DROP_GID` are set, the process uses `PR_SET_KEEPCAPS`, clears supplementary groups, then calls `setgid`/`setuid`.
5. If sandboxing is requested, the seccomp filter is installed with `TSYNC` across all existing threads; then analysis begins.

Without the environment variables, no privilege drop occurs. A service manager should supply ambient capabilities (`CAP_NET_RAW`, `CAP_NET_ADMIN`) if you use a non-root unit. Without `--sandbox`/`NEWA_SANDBOX`/`sandbox.enabled`, no syscall filter is installed.

### Why detectors are split into headers and `.cpp` files

Each detector declares its `IDetector` interface in a small header and implements `on_frame`/`on_tick` in a matching `.cpp` under `src/detect/`. `make_default_detectors()` registers all 13 in a fixed order. A reviewer can still read one small rule per file, but the implementation no longer drags every detector's state and includes into each translation unit. This keeps incremental builds and unit-test builds fast, and it lets the linker catch missing rule implementations.

### Alert identity

`make_alert_id()` hashes rule, BSSID, SSID, a truncated timestamp, and a per-key nonce with FNV-1a, then prefixes the 16-hex-digit result with `newa-`. IDs are stable enough for correlation but unique across dedup windows.

---

## Parser coverage

### Radiotap

Parsed fields: version, header length, TSFT, channel frequency and flags, signal/noise dBm, rate, antenna, RX flags, and the FCS/short-preamble flags. Extended presence bitmaps are consumed correctly, including chained extension words. Unknown present fields are rejected rather than guessed. Frames marked with a bad FCS are dropped; an appended FCS is stripped.

### 802.11

- Frame control version, type, subtype, DS bits, retry, fragmentation, protection, and order bits.
- Address fields, duration/ID, sequence/fragment numbers.
- Management fixed fields: beacon timestamp, interval, capabilities, reason/status codes.
- Classification into beacon, probe request/response, association/reassociation, authentication, deauthentication, disassociation, action, data, and control.
- Truncated or malformed bodies are counted, not alerted on.

### Information elements

SSID (including hidden SSID), supported/extended rates, DS channel, country, BSS load, channel switch, HT/VHT/HE capabilities and operations, RSN, WPA vendor IE, WPS vendor attributes, mobility domain, RM capabilities, and vendor OUIs.

Security classification understands PSK/EAP/SAE/OWE AKM suites and PMF capability/requirement bits, including WPA2/WPA3 transition mode.

---

## Privacy and data handling

- BSSIDs are network infrastructure identifiers and remain readable in alerts because they are needed for investigation. Group addresses also remain readable.
- Client addresses in `src`/`dst` are salted `client-xxxxxxxxxxxxxxxx` pseudonyms by default. Set `--raw-macs`, `NEWA_RAW_MACS=1`, or `privacy.raw_macs: true` only for a controlled lab or investigation where raw client identities are necessary.
- Change `client_salt` per deployment. Pseudonyms are stable for a fixed salt, which allows correlation without publishing the hardware address by default.
- No data-payload contents are parsed or logged. The optional evidence pcap contains the original captured bytes, so enable it only when its directory is protected and retention is understood.
- Evidence is off by default. When enabled, it is bounded by `frame_capacity`, `max_alerts`, and `max_bytes`; older artefacts are deleted first.
- `evidence_ref` is empty when evidence is disabled or no buffered frames match the alert link type. `trust_score` is always populated by `Pipeline` and explained in `explanation`.
- The optional SQLite history database contains only the existing alert fields, including pseudonymous client addresses under the default privacy settings. It is created with mode `0600` and should live in a restricted directory.
- Capture files are read by `replay`; the only pcap files written by the application are opt-in evidence artefacts.

Suggested hardening:

```bash
sudo install -d -m 0750 /etc/notevilwifianymore /var/log/notevilwifianymore \
  /var/lib/notevilwifianymore/evidence
sudo touch /var/log/notevilwifianymore/alerts.jsonl
sudo chmod 0640 /var/log/notevilwifianymore/alerts.jsonl
sudo chown root:adm /var/log/notevilwifianymore/alerts.jsonl
```

Never commit credentials, tokens, or sudo passwords to the repository. If a secret has been shared in chat or pasted into a config, rotate it.

---

## Operations / service example

Phase 3A still does not ship packaging, but a systemd unit can be written manually. Adjust paths and user/group to your system.

```ini
[Unit]
Description=notEvilWifianymore passive 802.11 WIDS
After=network.target
Wants=network.target

[Service]
Type=simple
User=root
Environment=NEWA_DROP_UID=1000
Environment=NEWA_DROP_GID=1000
Environment=NEWA_SANDBOX=1
Environment=NEWA_JSON_LOG=/var/log/notevilwifianymore/alerts.jsonl
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
ExecStart=/usr/local/bin/notevilwifianymore monitor -i wlan0 -c /etc/notevilwifianymore/config.yaml
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Notes:

- The interface must already be in monitor mode, or a precursor unit/`iw` command must set it up.
- `CAP_NET_RAW` is needed for pcap; `CAP_NET_ADMIN` is needed for channel hopping.
- If you do not want privilege drop, remove the `NEWA_DROP_*` lines.
- Remove `NEWA_SANDBOX=1` only if your kernel lacks seccomp/`TSYNC` support; a failed explicit sandbox request is fatal by design.
- Use `--syslog` or `log_file:` for operational logs; keep JSONL separate for machine parsing.
- Send `SIGHUP` to reload validated configuration without restarting. Invalid configs are rejected and the running pipeline is left unchanged.
- If evidence is enabled, create and protect the evidence directory before starting the service.

---

## Testing

Run the full suite:

```bash
ctest --test-dir build/Release --output-on-failure
```

Expected result in the verified build: **78/78 tests passed**.

CI runs the same suite on GCC/Clang Debug/Release builds, then runs ASan, UBSan, TSan, coverage, and sandboxed CLI smoke-check jobs. See [docs/RELEASING.md](docs/RELEASING.md#ci-workflow) for details.

The suite includes a real `tests/fixtures/sample.pcap` capture (radiotap link type, 67 frames) with two golden files:

- `tests/fixtures/frames.json` is generated independently by `tests/fixtures/generate_fixture.py` and asserts the exact parser output for every frame.
- `tests/fixtures/alerts.json` asserts the exact alert stream produced by replaying the capture through `Pipeline` with the checked-in baseline. The fixture deliberately exercises all 13 detection rules.

To intentionally update the alert golden file after a detection-logic change, run:

```bash
NEWA_UPDATE_GOLDEN=1 ./build/Release/newa_tests \
  --gtest_filter='PcapFixtureTest.ReplayMatchesGoldenAlerts'
```

Review the diff before committing it; do not update the golden file just to make a failing test pass. The Phase 2A golden alert refresh is intentional: client `src`/`dst` values are salted pseudonyms, `trust_score` is populated, and `evidence_ref` remains empty because the golden replay does not enable an evidence ring.

Smoke checks:

```bash
./build/Release/notevilwifianymore --version
./build/Release/notevilwifianymore monitor --dry-run -i wlan1
./build/Release/notevilwifianymore baseline-diff --left old.json --right new.json
./build/Release/notevilwifianymore query --db /tmp/alerts.sqlite --json
```

Expected version output:

```text
notEvilWifianymore 0.1.0 (passive 802.11 WIDS)
```

The test suite covers radiotap alignment and extended bitmaps, 802.11 header/fixed-body parsing, IE/security fingerprinting (including real big-endian RSN AKM selectors), all 13 detectors, baseline save/load/indexing/clock estimation, alert dedup/cooldown/rate limiting, YAML/environment/CLI precedence, rule overrides, case-insensitive severities, privacy pseudonyms, explainable trust scoring, bounded evidence pcap artefacts, stderr console routing, mode-specific validation, SQLite insert/query/count/prune, read-only and schema-error handling, bounded sinks, history config/CLI options, sandbox config/CLI options, opt-in enforcement in a child process, and an end-to-end pcap golden replay.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `configuration error: no interfaces configured` | Missing `-i` / empty `interfaces:` | Pass `-i wlan0` or add it to YAML |
| `baseline path is not writable` | Directory missing or permissions | Create parent dir; chown to target drop UID |
| `no usable baseline (...)` | Baseline missing/corrupt | Run `learn` again; check JSON syntax |
| `cannot open capture interface` | Interface name wrong, not monitor, or no `CAP_NET_RAW` | Check `iw dev`; run with sufficient capability |
| `nl80211 SET_WIPHY failed` | Driver/regulatory domain lacks channel control, or no `CAP_NET_ADMIN` | Try `--lock-channel`, check capabilities and regulatory domain |
| No frames in console | Wrong channel, adapter not monitor, or antenna disconnected | Verify `iw dev`, try `--band 2.4`, check cabling/hardware |
| `unsupported capture link type` in replay | Capture not radiotap/raw 802.11 | Recapture with a monitor-mode adapter |
| JSONL mixed with banner/logs | An older config routed alerts to stdout while other output stayed there too | Use `--json-log` for live output or `query --json` for history; banner, human output and logs are now on stderr |
| Too many duplicate alerts | Dedup/cooldown too short | Increase `alerts.dedup_window_ms` and `rule_cooldown_ms` |
| `ET-004` after firmware upgrade | Legitimate IE fingerprint change | Re-learn the baseline for that SSID |
| `ET-008` in a dense area | Many real APs | Raise `beacon_flood_bssids/ssids` |
| `sandbox activation failed: cannot enable seccomp thread synchronisation` | Kernel/libseccomp lacks `TSYNC` | Upgrade the kernel/libseccomp or disable the sandbox |
| `EPERM` in alerts/logs after enabling `--sandbox` | A code path needs a syscall outside the fixed allowlist | Check the syscall in `strace -f -e trace=all`; report it rather than widening the profile ad hoc |

Useful inspection commands:

```bash
iw dev
iw dev wlan0 info
ip link show wlan0
capsh --print | grep -E 'cap_net_(raw|admin)'
```

---

## Roadmap

Phase 3A adds CI, release automation, and community policy without changing the passive detection core. Later phases are expected to add:

- Deterministic scenario generator and larger regression captures.
- Web dashboard / SIEM adapter.
- Packaging for common distributions.

Non-goals remain constant: no TX, no injection, no credential recovery, no offensive tooling.

---

## Naming conventions

| Context | Name |
|---|---|
| Project / CMake project | `notEvilWifianymore` |
| Executable | `notevilwifianymore` |
| C++ namespace | `newa` |
| Package / directory / metric prefix | `notevilwifianymore`, `NEWA_`, `newa_`, `newa-` |
| Alert ID prefix | `newa-` |
| Alert schema version | `1.0` |
| Baseline schema version | `1.0` |

Keeping these names consistent makes logs, dashboards, packages, and detector IDs easy to correlate.

---

## License

This project is released under the MIT License. See [LICENSE](LICENSE) for the full text.

---

## Project policies

- [SECURITY.md](SECURITY.md) — supported versions, private vulnerability reporting, and in-scope boundaries.
- [CONTRIBUTING.md](CONTRIBUTING.md) — development workflow, required checks, and detector/fixture rules.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — community expectations and enforcement process.
- [docs/RELEASING.md](docs/RELEASING.md) — CI jobs, versioning rules, and tag-driven release steps.
- Issue forms and the pull request checklist live in `.github/`.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow. In short, when changing detection logic:

1. Keep the tool strictly receive-only.
2. Add or update a GoogleTest case for the rule you touch.
3. Avoid raw client identifiers in new alert fields unless operationally essential.
4. Preserve the `newa-` ID prefix and schema versioning rules.
5. Run the full build and `ctest` before submitting a change.

Bug reports are most useful when they include the CLI mode, YAML config with secrets removed, sanitised version output, and relevant log lines. Use the [bug report form](https://github.com/dolukadehiterstut/notEvilWifianymore/issues/new/choose) so those details are captured consistently; report vulnerabilities privately via [SECURITY.md](SECURITY.md).
