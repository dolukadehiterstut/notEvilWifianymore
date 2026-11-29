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
- Version: `0.1.0` (feature phase 2C; delivery phase 3A; validation phase 3C; packaging phase 3D; dashboard phase 4; integrations phase 5)
- Language: C++17
- Alert schema: `1.0`
- History schema: `1`
- Dashboard snapshot schema: `1`
- Integration record formats: `jsonl`, `cef`, `leef`, `splunk` (alert schema `1.0`)
- Default baseline path: `/etc/notevilwifianymore/baseline.json`

---

## Table of contents

- [Choose your path](#choose-your-path)
- [What this is (and is not)](#what-this-is-and-is-not)
- [Start here: the 60-second version](#start-here-the-60-second-version)
- [Status](#status)
- [Quick start for standard users](#quick-start-for-standard-users)
- [What to do when an alert fires](#what-to-do-when-an-alert-fires)
- [Everyday operator recipes](#everyday-operator-recipes)
- [Build from source](#build-from-source)
- [Arch Linux packaging](#arch-linux-packaging)
- [Command-line reference](#command-line-reference)
- [Configuration](#configuration)
- [Environment variables](#environment-variables)
- [Sandbox](#sandbox)
- [Baselines](#baselines)
- [Alerts and JSONL output](#alerts-and-jsonl-output)
- [Alert history and query](#alert-history-and-query)
- [Dashboard snapshots](#dashboard-snapshots)
- [Integrations and local forwarding](#integrations-and-local-forwarding)
- [Scenario generator](#scenario-generator)
- [Validation suite](#validation-suite)
- [Detection rules](#detection-rules)
- [Architecture for geeks](#architecture-for-geeks)
- [Parser coverage](#parser-coverage)
- [Privacy and data handling](#privacy-and-data-handling)
- [Operations / service example](#operations--service-example)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Glossary](#glossary)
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
- Generate a self-contained, self-refreshing local HTML dashboard from SQLite history and/or JSONL alerts.
- Export alerts as JSONL, CEF, LEEF, or Splunk records, and forward them to a local file or a local AF_UNIX syslog socket.
- Benchmark benign captures and run golden regression suites entirely offline, including multi-adapter captures merged by timestamp.
- Reload detector, alert, privacy, rule, and evidence settings on `SIGHUP` after validating them.
- Optionally drop root privileges after opening capture and channel-control handles.
- Optionally install a restrictive `libseccomp` syscall sandbox after all privileged setup is complete.

### It does not

- Send **any** 802.11 frame. There is no TX path in the codebase.
- Inject, replay, forge deauthentication frames, or run crackers.
- Decode or store data-payload contents such as credentials. The optional evidence pcap contains raw captured bytes, but no payload parser or credential decoder exists.
- Scan by probing; it does not transmit probe requests.
- Host a dashboard server, listen on a socket for it, or make external network calls. The dashboard is a local HTML file that the browser reloads; Arch Linux packaging is available under [`packaging/arch/`](packaging/arch/).

### Why "listen-only" matters

An evil-twin or deauth detector must observe frames; it does not need to transmit. Keeping the tool receive-only reduces both legal risk and the chance that the sensor itself becomes the thing an incident responder has to explain. Channel hopping changes the **local receive frequency** via `nl80211`; it does not put frames on the air.

---

## Choose your path

This README is deliberately layered so you only read what you need.

- **Just want to use it?** Read [Start here: the 60-second version](#start-here-the-60-second-version), [Quick start for standard users](#quick-start-for-standard-users), [Detection rules](#detection-rules), [What to do when an alert fires](#what-to-do-when-an-alert-fires), and [Troubleshooting](#troubleshooting). You do not need to know C++.
- **Want to understand or extend it?** Read [Architecture for geeks](#architecture-for-geeks), [Parser coverage](#parser-coverage), [Validation suite](#validation-suite), [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/SCHEMA.md`](docs/SCHEMA.md), and [CONTRIBUTING.md](CONTRIBUTING.md).
- **Evaluating it for deployment?** Read [Status](#status), [Privacy and data handling](#privacy-and-data-handling), [Sandbox](#sandbox), [Operations / service example](#operations--service-example), and [SECURITY.md](SECURITY.md).

Every path has the same non-negotiable rule: the process listens only. It never sends a frame.

---

## Start here: the 60-second version

Think of `notEvilWifianymore` as a security camera for Wi-Fi you own or are authorised to observe. You point a monitor-mode adapter at the air, teach the tool what your access points normally look like, and then leave it listening. When observed frames contradict that learned picture, it writes an alert. It does not challenge, block, deauthenticate, probe, or repair anything.

```text
passive frames -> parse -> learn baseline -> compare -> 13 rules -> filter/explain -> console / JSONL / SQLite / local dashboard / local integrations
```

| Plain-language question | What the tool does |
|---|---|
| "Is someone pretending to be my Wi-Fi?" | Compares BSSID, SSID, channel, security settings, and IE fingerprints against your baseline (`ET-001`..`ET-004`, `ET-007`). |
| "Is one radio claiming many identities?" | Tracks sequence numbers, repeated probe answers, and beacon floods (`ET-005`, `ET-006`, `ET-008`). |
| "Is someone disrupting clients?" | Watches deauthentication/disassociation rates, broadcast frames, reason codes, and deauth-then-rogue-AP patterns (`DA-001`..`DA-005`). |
| "How do I judge an alert?" | Each alert carries severity, confidence, an explainable `trust_score`, a reason string, and a recommended passive action. |
| "What does it do back?" | Nothing on the air and nothing off-box. Alerts go only to the console, JSON Lines, optional local files/database, a local HTML snapshot, and local file/AF_UNIX syslog forwarding. |

There is no cloud service, account, external reputation lookup, or outbound network call. After dependencies are installed, the sensor works offline. It is a detector, not a Wi-Fi password cracker and not a blocker.

---

## Status

Phase 5 extends the passive Phase 1/2A/2B/2C/3A/3B/3C/3D/4 core with local alert integrations and live forwarding. Phase 4 added a file-only HTML dashboard. Runtime capture and detection behavior is unchanged from Phase 2C:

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
| Dashboard | File-only static HTML snapshot with embedded JSON, inline CSS/JS, KPI cards, severity/AP/timeline views, and filterable alert history; no server socket |
| Integrations | File-only `export` to `jsonl`/`cef`/`leef`/`splunk`, `forward` to a local file or AF_UNIX syslog, and startup-only live forwarding on `monitor`/`replay` |
| Scenario generation | Ten fixed offline captures with generated baseline and manifest; deterministic from `--start-us` |
| Validation | Benign false-positive benchmarks, timestamp-merged multi-adapter captures, golden JSONL regression cases, and suite manifest schema `1` |
| CLI | `learn`, `monitor`, `replay`, `baseline-diff`, `query`, `dashboard`, `export`, `forward`, `scenario`, `benchmark`, `regression`, `--db`, `--jsonl`, `--history`, `--history-max-rows`, `--sandbox`, `--dry-run`, `--json-log`, `--raw-macs`, `--min-severity`, `--rules`, `--evidence`, `--forward-file`, `--forward-syslog`, `--forward-format` |
| Delivery | GitHub Actions CI matrix, sanitizers, coverage, sandboxed CLI smoke checks, scenario/validation smoke checks, dashboard/integration smoke checks, packaging smoke checks, tag-driven releases |
| Packaging | AUR-ready `PKGBUILD`/`.SRCINFO`, CMake install rules, deterministic source/binary archives, and `SHA256SUMS.txt` verification |
| Policies | `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and PR templates |
| Docs | `docs/ARCHITECTURE.md`, `docs/SCHEMA.md`, `docs/RELEASING.md`, `config/rules.example.yaml`, `CHANGELOG.md` |
| Tests | GoogleTest suite (106 cases), packaging `unittest` suite, real pcap golden replay, generated scenario replay checks, validation suite golden checks, dashboard snapshot/escaping checks, and integration/forwarding checks |

The dashboard is generated by a file-only command; there is no dashboard server or listener. Integrations are likewise local: exports write files/stdout, forwarding targets are a local file or an AF_UNIX datagram syslog socket, and no HTTP/webhook/DNS/`AF_INET`/`AF_INET6` egress exists.

The alert JSON schema remains `1.0`; Phase 2A filled existing `trust_score` and `evidence_ref` fields instead of adding new ones. The SQLite database has its own `history_schema = 1` metadata key and stores only those same alert fields — no frame payloads or credentials. Dashboard snapshots use schema `1` for their embedded data; integration records are deterministic encodings of the same alert schema `1.0` fields under the format names `jsonl`, `cef`, `leef`, and `splunk`.

---

## Quick start for standard users

These commands assume a Linux machine with a Wi-Fi adapter that supports monitor mode and a normal `sudo` prompt. Use a dedicated adapter if possible; the sensor will hop channels and will not be suitable for ordinary connectivity while running.

### Before you begin

You need:

- Linux with `libpcap`, `libnl`, SQLite, and seccomp development packages available at build time.
- A Wi-Fi adapter whose driver supports **monitor mode**; USB adapters with a suitable chipset are usually easiest.
- Enough privilege to open a raw capture socket and change the interface's receive channel, or equivalent capabilities granted by a service manager.
- A writable path for the learned baseline, plus optional protected directories for JSONL logs, evidence pcaps, and SQLite history.
- Authorisation to observe the networks in range.

Check what the kernel sees before changing anything:

```bash
iw dev
iw list
```

`iw list` only reads adapter capabilities; it does not scan or transmit. Look for `monitor` in supported interface modes. If you plan to hop channels, also confirm your regulatory domain allows the bands you intend to observe.

The first run is: **monitor mode → learn → monitor → review alerts → tune**. Steps 1–6 below follow that order.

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

### 7. Review a dashboard and export alerts offline

Both commands read the same history/JSONL inputs and never touch the radio:

```bash
./build/Release/notevilwifianymore dashboard \
  --db /var/lib/notevilwifianymore/history.sqlite \
  --output /tmp/newa-dashboard.html --refresh-seconds 30

./build/Release/notevilwifianymore export \
  --db /var/lib/notevilwifianymore/history.sqlite \
  --severity HIGH --format cef --output /tmp/high-alerts.cef
```

Open the HTML file locally and let the browser reload it after a local process regenerates it. See [Dashboard snapshots](#dashboard-snapshots) and [Integrations and local forwarding](#integrations-and-local-forwarding) for all options.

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
| Python 3.10+ | Release/packaging tooling | Used by `tools/release_artifacts.py` and `tests/test_packaging.py` |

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

The install rules place the binary, docs, license, and example rules file under standard `GNUInstallDirs` locations. To stage an install without touching the live system:

```bash
DESTDIR=/tmp/newa-install cmake --install build/Release
```

Installed paths include `usr/bin/notevilwifianymore`, `usr/share/doc/notevilwifianymore/`, `usr/share/licenses/notevilwifianymore/LICENSE`, and `usr/share/notevilwifianymore/rules.example.yaml` under the staging root.

### Sanitizer and coverage presets

```bash
cmake --preset ASan && cmake --build --preset ASan && ctest --preset ASan
cmake --preset UBSan && cmake --build --preset UBSan && ctest --preset UBSan
cmake --preset TSan && cmake --build --preset TSan && ctest --preset TSan
cmake --preset Coverage && cmake --build --preset Coverage && ctest --preset Coverage
```

Or use the CMake options directly: `NEWA_ENABLE_ASAN`, `NEWA_ENABLE_UBSAN`, `NEWA_ENABLE_TSAN`, `NEWA_ENABLE_COVERAGE`.

## Arch Linux packaging

AUR-ready metadata lives in [`packaging/arch/`](packaging/arch/). It builds from the tagged, byte-reproducible source tarball and pins that archive's SHA-256 checksum; it never builds from live capture state or a mutable working tree.

Once the package is published to the AUR:

```bash
paru -S notevilwifianymore
# or
yay -S notevilwifianymore
```

For a manual build, copy `PKGBUILD` and `.SRCINFO` into an empty directory and run `makepkg -si`. See [`packaging/arch/README.md`](packaging/arch/README.md) for the checksum policy and release-update procedure.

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
| `dashboard` | Generate a static, self-refreshing local HTML snapshot from SQLite and/or JSONL alerts |
| `export` | Export alerts from SQLite and/or JSONL as JSONL, CEF, LEEF, or Splunk records |
| `forward` | Forward alerts to a local file or a local AF_UNIX syslog socket |
| `scenario` | Generate deterministic offline pcap scenarios for testing and documentation |
| `benchmark` | Measure alerts from benign offline captures against an alert budget |
| `regression` | Run an offline suite of golden alert and rule-count regression cases |

`--version` works anywhere. `--help-all` shows help for every subcommand.

### Common options

These are accepted by `learn`, `monitor`, `replay`, `baseline-diff`, and `query`. `scenario`, `benchmark`, `regression`, `dashboard`, `export`, and `forward` are standalone file-only modes: they do not use the runtime configuration, interfaces, or sandbox options below, but they do accept the verbosity flags; see [Scenario generator](#scenario-generator), [Validation suite](#validation-suite), [Dashboard snapshots](#dashboard-snapshots), and [Integrations and local forwarding](#integrations-and-local-forwarding). The `--forward-*` options below are added only to `monitor` and `replay`, where they take effect at startup; other subcommands reject them.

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
| `--forward-file PATH` | Also forward emitted alerts to this local file on `monitor`/`replay`; startup-only. |
| `--forward-syslog PATH` | Also forward emitted alerts to this local AF_UNIX datagram socket on `monitor`/`replay`; startup-only. |
| `--forward-format FORMAT` | Record format for live forwarding: `jsonl`, `cef`, `leef`, or `splunk`. |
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
| `dashboard`, `export`, `forward` | `--db PATH` / `--jsonl PATH` | Alert sources; each is repeatable, and at least one is required. |
| `dashboard`, `export`, `forward` | `--rule ID`, `--severity LEVEL`, `--bssid MAC`, `--ssid SSID`, `--since MS`, `--until MS` | Same combinable filters as `query`. |
| `dashboard`, `export`, `forward` | `--limit N` | Keep only the newest alerts after merging/dedup; default 1000. |
| `dashboard` | `--output HTML` | HTML output path. Required. |
| `dashboard` | `--title TEXT` | Dashboard title. |
| `dashboard` | `--refresh-seconds N` | Browser reload interval in seconds; default 30, `0` disables. |
| `export` | `--format FORMAT` | `jsonl` (default), `cef`, `leef`, or `splunk`. |
| `export` | `--output PATH` | File output path, or `-` for stdout. Required. |
| `forward` | `--target TARGET` | `file` (default) or `syslog`. |
| `forward` | `--format FORMAT` | `jsonl` (default), `cef`, `leef`, or `splunk`. |
| `forward` | `--output PATH` | File target output, or `-` for stdout; required with `--target file`. |
| `forward` | `--socket AF_UNIX_PATH` | Local syslog socket; required with `--target syslog`. |
| `scenario` | `--list` | List all scenario names and exit. |
| `scenario` | `--name NAME` | Scenario to generate. Required unless `--list` is used. |
| `scenario` | `--output-dir DIR` | Directory for the generated pcap, baseline, and manifest. Required. |
| `scenario` | `--start-us N` | Timestamp of the first packet in microseconds. Default 1000000. |
| `scenario` | `-v, --verbose` / `-q, --quiet` | Adjust log verbosity; `--verbose` is repeatable. |
| `benchmark` | `-b, --baseline PATH` | Baseline JSON used by the benchmark. Required. |
| `benchmark` | `-r, --read PATH` | Offline capture to replay; repeatable. Required. |
| `benchmark` | `--interface NAME` | Logical adapter name for one `--read` capture; repeatable, at most one per capture. Defaults to `adapter-N`. |
| `benchmark` | `--max-alerts N` | Maximum emitted alerts allowed before the benchmark fails. Default `0`. |
| `benchmark` | `--client-salt SALT` | Privacy salt for client pseudonyms. Default `newa-validation`. |
| `regression` | `-s, --suite PATH` | Validation suite JSON manifest. Required. |
| `benchmark`, `regression` | `-v, --verbose` / `-q, --quiet` | Adjust log verbosity; `--verbose` is repeatable. |

`--json` and `--count` cannot be combined. Query results are ordered newest first by timestamp and alert ID.

Replay supports radiotap link type `127` and raw 802.11 link type `105`. Packets larger than 4096 bytes are skipped.

`replay` does not require `-i/--interface`; validation uses a temporary `offline-replay` interface name internally. `benchmark` and `regression` never open a radio or live pcap handle; they read capture files only and skip config discovery, sandbox setup, signal handlers, and the live banner.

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

Build a local HTML report from JSONL and filter it:

```bash
./build/Release/notevilwifianymore dashboard \
  --jsonl /var/log/notevilwifianymore/alerts.jsonl \
  --severity HIGH --since 1700000000000 \
  --title 'Lab WIDS' --refresh-seconds 30 \
  --output /tmp/newa-dashboard.html
```

Export and forward deterministically without a network client:

```bash
./build/Release/notevilwifianymore export \
  --jsonl /tmp/high-alerts.jsonl --format splunk \
  --output /tmp/high-alerts.log

./build/Release/notevilwifianymore forward \
  --jsonl /tmp/high-alerts.jsonl --target file \
  --format jsonl --output - > /tmp/forwarded.jsonl
```

Generate a deterministic mixed-attack capture:

```bash
./build/Release/notevilwifianymore scenario --list
./build/Release/notevilwifianymore scenario \
  --name mixed --output-dir /tmp/newa-scenario --start-us 2000000
```

Benchmark a benign capture and run the checked-in regression suite:

```bash
./build/Release/notevilwifianymore benchmark \
  --baseline tests/fixtures/office-baseline.json \
  --read tests/fixtures/benign-office.pcap \
  --max-alerts 0

./build/Release/notevilwifianymore regression \
  --suite tests/fixtures/validation-suite.json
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

## Dashboard snapshots

Phase 4 adds a `dashboard` subcommand that writes one **static, self-contained HTML file**. It reads one or more `--db` SQLite history files and/or `--jsonl` alert files, applies the same combinable filters as `query` (`--rule`, `--severity`, `--bssid`, `--ssid`, `--since`, `--until`), merges and deduplicates by alert ID, and keeps the newest `--limit` alerts (default 1000). `--output <html>` is required; `--title` and `--refresh-seconds` (default 30, `0` disables) are optional.

```bash
./build/Release/notevilwifianymore dashboard \
  --db /var/lib/notevilwifianymore/history.sqlite \
  --jsonl /var/log/notevilwifianymore/alerts.jsonl \
  --rule ET-001 --severity HIGH \
  --limit 500 --title 'Lab WIDS' --refresh-seconds 60 \
  --output /tmp/newa-dashboard.html
```

The HTML contains embedded JSON in `<script id="newa-data" type="application/json">`, plus inline CSS and JS. There are no external URLs, scripts, fonts, or network calls: opening the file is enough. The `<meta http-equiv="refresh">` tag makes the browser reload the local file, so "live" views are snapshots regenerated by a separate local process (for example, a cron job or service unit) writing the same path. The dashboard never opens a listening socket.

The embedded snapshot uses dashboard schema `1`: `schema_version`, `title`, `generated_at`, `refresh_seconds`, `source_count`, `severity_counts`, `alerts` (schema `1.0` alert objects with an added `timestamp_iso`), `access_points`, and `timeline`. The page renders KPI cards, a severity distribution, an AP activity table with bars, timeline buckets, and a filterable alert history. All embedded user text is HTML- and JSON-escaped. Output files are written atomically with mode `0600`.

This is a file-only mode: `dashboard` skips config discovery, signal handlers, sandbox setup, and the live banner. See [docs/SCHEMA.md](docs/SCHEMA.md#dashboard-snapshot-schema-1).

---

## Integrations and local forwarding

Phase 5 adds two file-only subcommands for moving the same versioned alert records into local tooling:

- `export` reads `--db`/`--jsonl`, applies the shared filters and `--limit`, and writes `--format jsonl|cef|leef|splunk` (default `jsonl`) to `--output PATH` or `-` for stdout.
- `forward` reads the same sources, filters, and limit, then sends records to `--target file` (with `--output PATH|-`) or `--target syslog` (with `--socket AF_UNIX_PATH`). The default target is `file`.

```bash
./build/Release/notevilwifianymore export \
  --db /var/lib/notevilwifianymore/history.sqlite \
  --severity HIGH --format cef --output /tmp/high-alerts.cef

./build/Release/notevilwifianymore forward \
  --jsonl /tmp/high-alerts.jsonl \
  --target syslog --socket /run/newa/syslog.sock --format leef
```

JSONL records are byte-identical to `Alert::to_json_line()`. CEF, LEEF, and Splunk are deterministic local encodings of the same alert schema `1.0` fields; they are not new alert schemas. Syslog records add `<PRI>` framing (local0 facility, severity mapped from the alert level) and are sent as AF_UNIX `SOCK_DGRAM` datagrams. Exported and forwarded files are created with mode `0600`. There is no HTTP, webhook, DNS, `AF_INET`, or `AF_INET6` egress.

`monitor` and `replay` can enable the same sinks at runtime with startup-only `--forward-file`, `--forward-syslog`, and `--forward-format`. A `SIGHUP` reload does not rebuild those forwarding sinks; restart the process to change their paths, socket, or format. Both integration subcommands skip config discovery, signal handlers, sandbox setup, and the live banner. See [docs/SCHEMA.md](docs/SCHEMA.md#integration-record-formats).

---

## Scenario generator

Phase 3B adds an offline generator for repeatable test captures. It writes files only: it does not open a radio, call `pcap_open_live()`, touch nl80211, inject frames, replay traffic onto a channel, or transmit in any way. Timestamps come only from `--start-us`; no wall clock or randomness is used. Re-running the same name and start timestamp produces byte-identical files.

```bash
./build/Release/notevilwifianymore scenario --list

./build/Release/notevilwifianymore scenario \
  --name mixed \
  --output-dir /tmp/newa-scenario \
  --start-us 2000000
```

Each run creates `<name>.pcap`, `<name>.baseline.json`, and `<name>.manifest.json` in the output directory. The capture uses classic pcap link type `127` (radiotap), and the generated baseline is learned only from frames explicitly marked as baseline sources; attack frames are excluded so replay can detect them. The manifest records the scenario, description, generator, link type, start timestamp, frame count, baseline AP count, output filenames, and target rules. See [docs/SCHEMA.md](docs/SCHEMA.md#scenario-manifest-schema-1) for the manifest fields.

| Scenario | What it exercises |
|---|---|
| `benign` | Known, healthy AP traffic; expected to produce no alerts |
| `evil-twin` | Stronger unknown AP claims the learned protected SSID |
| `security-downgrade` | Unknown AP offers the learned SSID with weaker security |
| `unexpected-channel` | Learned BSSID appears on a frequency outside its baseline |
| `fingerprint-mismatch` | Learned BSSID changes its IE fingerprint |
| `sequence-anomaly` | One BSSID emits interleaved, backward-stepping sequence numbers |
| `karma` | One BSSID answers probes for many distinct SSIDs |
| `beacon-flood` | Many unique BSSIDs and SSIDs beacon at one instant |
| `deauth` | Broadcast deauth, targeted burst, and rogue AP on the learned SSID |
| `mixed` | All attack scenarios in one capture; targets all ET-001..ET-008 and DA-001..DA-005 rules |

Verify a generated scenario with the same offline replay path used for real captures:

```bash
./build/Release/notevilwifianymore replay \
  -r /tmp/newa-scenario/mixed.pcap \
  --baseline /tmp/newa-scenario/mixed.baseline.json
```

The `benign` scenario should emit no alerts; `mixed` should emit alerts for every rule in its manifest. Generated files are test artefacts and are intentionally not committed as fixtures unless a golden capture is explicitly added.

---

## Validation suite

Phase 3C adds two file-only commands for validating detection quality without touching the radio:

- `benchmark` replays one or more benign captures against a baseline and reports the alert rate against a configured budget. It is useful for measuring false positives after a parser, threshold, or detector change.
- `regression` replays every case in a JSON manifest and checks alert counts, per-rule counts, and exact golden alert JSONL output. It is useful for proving that known attack patterns still fire.

Both commands read classic pcap or pcapng files with link type `127` (radiotap) or `105` (raw 802.11). They skip config discovery/validation, sandbox preparation, signal handlers, and the live banner. JSON results go to stdout; the human summary and failures go to stderr. Exit status is `0` only when all budgets and expectations pass.

```bash
# Benign office capture: expected zero alerts.
./build/Release/notevilwifianymore benchmark \
  --baseline tests/fixtures/office-baseline.json \
  --read tests/fixtures/benign-office.pcap \
  --interface office-main \
  --max-alerts 0

# Two captures treated as two logical adapters, merged by timestamp.
./build/Release/notevilwifianymore benchmark \
  --baseline tests/fixtures/office-baseline.json \
  --read tests/fixtures/multi-adapter-west.pcap \
  --read tests/fixtures/multi-adapter-east.pcap \
  --interface office-west \
  --interface office-east \
  --max-alerts 30

# Full golden regression suite.
./build/Release/notevilwifianymore regression \
  --suite tests/fixtures/validation-suite.json
```

Multi-adapter validation is an offline model of a field deployment: each capture gets a logical `interface_name`, and packets from all captures are stably sorted by timestamp, then input index, then per-capture sequence number before reaching the normal parser and `Pipeline`. The result exposes `frames_by_interface`, but no radio, `pcap_open_live()`, or nl80211 handle is opened. The same baseline and client salt are used for every case so alert IDs and pseudonyms remain reproducible.

The committed fixtures under `tests/fixtures/` are deterministic, synthetic “real-world-shaped” captures generated by `tests/fixtures/generate_validation_fixtures.py`:

| Fixture | Purpose |
|---|---|
| `benign-office.pcap` + `office-baseline.json` | 24 known-AP frames with no expected alerts |
| `multi-adapter-west.pcap` + `multi-adapter-east.pcap` | Interleaved two-adapter field-style capture (9 + 11 frames) |
| `sample.pcap` + `baseline.json` | Existing 67-frame attack capture covering all 13 rules |
| `validation-suite.json` | Manifest tying baselines, captures, expectations, and golden files together |
| `*-alerts.jsonl` | Exact expected alert records for each suite case |

See [docs/SCHEMA.md](docs/SCHEMA.md#validation-suite-manifest-schema-1) for the manifest fields and result JSON shapes. Manifest paths are resolved relative to the manifest directory. `expect.max_alerts` caps total alerts; `expect.rules` may give an exact integer or `min`/`max` bounds per rule; `expected_alerts` is compared line by line with the current `Alert::to_json_line()` output.

Operators may point a suite at their own redacted captures. Prefer synthetic or sanitized fixtures for committed tests: remove credentials and payload-bearing data, replace raw client identifiers, use a non-production salt, and never commit sensitive captures. A benign benchmark budget should reflect the local environment rather than being copied blindly from the example.

If a detection change intentionally alters golden alerts, refresh only the validation golden files and review the diff:

```bash
NEWA_UPDATE_VALIDATION_GOLDEN=1 ./build/Release/newa_tests \
  --gtest_filter='ValidationSuiteTest.RunsAllCasesAgainstGoldenAlerts'
```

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

## What to do when an alert fires

An alert is a prompt to investigate, not proof of an attack. The sensor cannot see who is holding a device, cannot transmit to challenge it, and cannot know every legitimate change in your environment. Use this loop:

1. **Read the fields.** `rule` tells you the pattern; `severity` is operator priority; `confidence` is the heuristic's own strength; `explanation` gives observed values; `recommended_action` suggests a passive next step.
2. **Judge the trust score.** `trust_score` is how closely the observed AP matches your learned baseline, from 0 to 100. A low score with high confidence deserves attention. A high score does not prove safety, and a low score alone is not proof of malice.
3. **Compare with the baseline.** Use `baseline-diff` after planned AP changes so you do not chase expected firmware or channel changes.
4. **Correlate.** Look for the same BSSID, SSID, or client pseudonym in other alerts and in your own AP logs. `query` filters are designed for this.
5. **Preserve the record.** Keep the JSONL file and, if enabled, the restricted evidence directory. Query results can be exported to JSONL without touching the radio.
6. **Stay passive.** Do not transmit, deauthenticate, probe, or try to "test" the suspected device with this tool. Physically locate it, check devices you own, and report through the appropriate owner, venue, or provider channel.

| Alert family | What it usually means | Safe next step |
|---|---|---|
| `ET-001`, `ET-002`, `ET-004`, `ET-007` | A device claims your SSID with an unexpected BSSID, security mode, fingerprint, or signal strength | Compare with your baseline, physically locate the transmitter, check your own AP configuration |
| `ET-003`, `ET-005` | Known BSSID on a new channel, or inconsistent sequence numbers | Consider mesh/load balancing and recent channel-plan changes; re-learn if legitimate |
| `ET-006`, `ET-008` | Many SSIDs answered by one BSSID, or a beacon flood | Look for hotspot/mesh behaviour or test equipment before treating it as hostile |
| `DA-001`..`DA-005` | Deauthentication/disassociation abuse, including deauth followed by a new AP on your SSID | Preserve timestamps and the claimed BSSID; check logs on APs you own; increase monitoring coverage if possible |

For a confirmed unauthorised device, the useful actions are operational and physical: document it, reduce exposure according to your own policy, update credentials or configuration on infrastructure you own, and involve the appropriate network owner. This project deliberately has no "respond" mode.

---

## Everyday operator recipes

These are short, copyable patterns for tasks that come up after the first run. Each one is offline or passive unless explicitly noted.

### Validate before touching the radio

```bash
./build/Release/notevilwifianymore monitor -i wlan0 -c config.yaml --dry-run
```

`--dry-run` reports the selected config source, interfaces, baseline, history, and sandbox state, then exits. It opens no capture handle.

### Analyse a capture without hardware

```bash
./build/Release/notevilwifianymore replay \
  -r /tmp/capture.pcap \
  --baseline /etc/notevilwifianymore/baseline.json \
  --json-log > /tmp/replay-alerts.jsonl
```

`replay` supports radiotap and raw 802.11 captures and is the safest way to test a rule change or reproduce a report.

### Re-learn after a planned change

```bash
./build/Release/notevilwifianymore baseline-diff \
  --left /etc/notevilwifianymore/baseline.json \
  --right /etc/notevilwifianymore/baseline.new.json

sudo mv /etc/notevilwifianymore/baseline.new.json \
        /etc/notevilwifianymore/baseline.json
```

Review the diff first. Re-learning after an AP replacement, firmware upgrade, or channel-plan change prevents expected changes from looking like spoofing.

### Reduce noise without turning detection off

Prefer tighter thresholds and longer dedup windows over disabling rules:

```yaml
detectors:
  beacon_flood_bssids: 80
  karma_ssid_threshold: 10

alerts:
  dedup_window_ms: 10000
  rule_cooldown_ms: 5000
```

Then validate with `--dry-run` and a `replay` of representative traffic. See [rule overrides](#rule-overrides) for per-rule controls. For repeatable checks, run the offline validation commands from [Validation suite](#validation-suite):

```bash
./build/Release/notevilwifianymore benchmark \
  --baseline /path/to/benign-baseline.json \
  --read /path/to/redacted-benign-capture.pcap \
  --max-alerts 0

./build/Release/notevilwifianymore regression \
  --suite /path/to/redacted-validation-suite.json
```

### Keep stdout machine-readable

```bash
./build/Release/notevilwifianymore monitor -i wlan0 --json-log \
  > /var/log/notevilwifianymore/alerts.jsonl \
  2> /var/log/notevilwifianymore/monitor.log
```

JSON Lines go to stdout; banners, human output, and logs go to stderr. A file destination can also be set with `json_log:` or `NEWA_JSON_LOG`. `benchmark` and `regression` follow the same split: machine-readable result JSON on stdout, summaries and failures on stderr.

### Back up state

```bash
sudo cp /etc/notevilwifianymore/baseline.json \
        /etc/notevilwifianymore/baseline.json.bak

sudo cp /var/lib/notevilwifianymore/history.sqlite \
        /var/lib/notevilwifianymore/history.sqlite.bak
```

Stop the monitor before copying SQLite files so the `-wal`/`-shm` companions are settled. Alert history contains pseudonymous identifiers by default and should be stored with restricted permissions.

### Verify a release or CI change

The exact build, test, sanitizer, coverage, and release commands live in [`docs/RELEASING.md`](docs/RELEASING.md). Workflow changes should also be checked with `actionlint`.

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
                              |
                         AlertForwarder (optional)
                              |-- local file
                              `-- local AF_UNIX syslog

Offline history/JSONL alerts --+--> dashboard -> self-contained HTML file
                              `--> export/forward -> local records or AF_UNIX syslog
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

### One-sentence model

Everything is a stream of observed bytes: capture threads read frames, parsers turn bytes into structured facts, the baseline says what "normal" looks like, thirteen rules compare facts with the baseline, and the alert layer decides what deserves a human's attention. The only bytes the process writes are logs, baselines, alert records, optional evidence copies of already-captured frames, local SQLite rows, self-contained HTML snapshots, and local integration records.

### Source map

| Path | Responsibility |
|---|---|
| `src/core/` | Logging, shared types, privilege drop, libseccomp setup |
| `src/parse/` | Radiotap, 802.11 header/body, information elements, frame assembly |
| `src/capture/` | libpcap readers and `nl80211` channel hopping |
| `src/baseline/` | Learned AP model, JSON persistence, indexed view, TSF clock estimation |
| `src/detect/` | One file per ET/DA rule plus registration and shared context |
| `src/alert/` | Alert IDs, rule overrides, dedup/cooldown/rate limiting, evidence ring, strict alert decoder and shared alert source loading |
| `src/dashboard/` | Static HTML snapshot generation with embedded schema-`1` data |
| `src/integrations/` | Deterministic export formats, local file/AF_UNIX forwarding, and live forwarder sink |
| `src/trust/` | Explainable passive trust scoring |
| `src/db/` | SQLite history writes and read-only query/export |
| `src/output/` | Human console rendering and JSON Lines |
| `src/app/` | CLI parsing, configuration precedence, pipeline orchestration |
| `src/scenario/` | Deterministic offline capture, baseline, and manifest generation |
| `src/validation/` | Offline capture merging, false-positive benchmarks, and regression suites |
| `tests/` | GoogleTest suite, golden fixtures, fixture generators, and the sample pcap |
| `docs/` | Architecture, schema, and release/CI procedures |

### Lifecycle of one captured frame

1. A pcap reader thread receives a frame from a monitor-mode interface and copies it into a fixed-size slot in a bounded single-producer/single-consumer ring.
2. The hopper thread may change the interface's **receive** frequency; it never writes a frame.
3. The analysis thread pops the slot and calls `parse_frame()`. Radiotap supplies channel/RSSI/flags, then the 802.11 header and management body are decoded, and information elements are parsed into a structured `Frame`.
4. If evidence is enabled, the original bytes are copied into a bounded per-interface ring before parsing. No payload interpretation happens.
5. `make_frame_event()` replaces client MACs with salted pseudonyms. BSSIDs and group addresses remain readable because detectors and operators need them.
6. The baseline view answers questions such as "is this BSSID known?", "is this SSID ours?", and "was this BSSID ever heard on this frequency?".
7. `TrustScorer` observes beacon/probe-response properties for later explanation; it does not emit alerts itself.
8. All thirteen detectors receive the frame and may produce candidate alerts through `DetectorContext`.
9. `AlertManager` applies rule enable/disable and overrides, severity floor, deduplication, per-rule cooldown, and the global rate limit.
10. Surviving alerts are enriched with the trust breakdown and an optional evidence filename, then handed to console, JSON Lines, and optional SQLite sinks.

### Determinism and offline replay

`replay` uses the same parsing and detection pipeline as live monitoring but reads a pcap/pcapng file instead of a radio. It accepts link types `127` (radiotap) and `105` (raw 802.11), skips frames larger than 4096 bytes, and does not require `-i`. This is why the golden fixtures can assert exact parser output and exact alert output for `tests/fixtures/sample.pcap`.

Determinism is bounded: timestamps in alerts come from the capture metadata or replay clock, IDs include a timestamp-derived component, and detector state depends on frame order. Replaying the same capture with the same baseline and configuration is therefore reproducible; live runs depend on which frames your adapter happens to hear. `benchmark` and `regression` use the same rule: multiple offline captures are merged by a deterministic sort, and the suite's client salt fixes pseudonymization.

### Alert policy in detail

| Stage | Effect | Why it exists |
|---|---|---|
| Rule overrides | Disable, re-severity, re-weight, or retune supported rules | Adapt to a real environment without editing C++ |
| Minimum severity | Drops alerts below the configured floor | Keeps low-value noise out of operator channels |
| Dedup | Suppresses identical `rule + BSSID + SSID + src + dst` within a window | Beacons repeat constantly by design |
| Per-rule cooldown | Limits repeated alerts from one rule | Prevents one persistent condition from flooding output |
| Global rate limit | Caps emitted alerts per rolling minute | Protects disks, downstream parsers, and humans |
| Enrichment | Appends trust factors and optional evidence reference | Explains why the alert fired and what to inspect |
| Sinks | Console, JSONL, and optional SQLite receive the same `Alert` | Keeps human and machine views consistent |

Counters for generated, emitted, deduplicated, cooled-down, rate-limited, severity-filtered, and overridden alerts are reported after `replay`.

### Schemas and storage

| Artifact | Version | Contents |
|---|---:|---|
| Alert JSON line | `1.0` | Versioned alert fields, including `trust_score` and `evidence_ref` |
| Baseline JSON | `1.0` | Learned APs, frequencies, security, fingerprints, RSSI range, TSF clock data |
| SQLite history | `1` | Only the already-defined alert fields, with metadata recording both schema versions |
| Dashboard snapshot | `1` | Embedded JSON in a self-contained HTML file; alert records remain schema `1.0` |
| Integration records | `jsonl`, `cef`, `leef`, `splunk` | Deterministic local encodings of alert schema `1.0` fields; no new alert fields |
| Local syslog framing | `<PRI>` + record | AF_UNIX datagram records only; local0 facility with severity mapped from the alert level |
| Scenario manifest | `1` | Generated scenario artefacts and target rules |
| Validation suite manifest | `1` | Offline cases, capture paths, expectations, and golden alert files |
| Evidence pcap | classic pcap | Original captured bytes, written only when explicitly enabled |

See [`docs/SCHEMA.md`](docs/SCHEMA.md) for exact field layouts and invariants.

### Failure behavior

- Invalid YAML, rule overrides, or CLI combinations are rejected before detection starts; `SIGHUP` reload keeps the last good state on failure.
- Truncated, malformed, or unknown frame fields are counted and skipped rather than guessed. Bad-FCS frames are dropped.
- A missing baseline is a warning, not a crash; rules that need learned data simply produce no alerts until a baseline exists.
- A history database with an unsupported schema is an error; `query` opens it read-only and cannot mutate it.
- An explicitly requested sandbox that cannot install fails closed; the run does not continue unsandboxed.
- Evidence, history, and rate limits are hard-bounded so a hostile or busy radio environment cannot exhaust memory or disk without operator limits.

### Threat model and honest limits

Observed frames are untrusted input. The parsers are defensive, limits are validated, and no frame is synthesized. The remaining limits are physical and analytical:

- A single adapter can only hear one receive frequency at a time, so hopping can miss short bursts on other channels.
- Hidden SSIDs, shielded rooms, far-away transmitters, and driver limitations can leave blind spots.
- RSSI depends on antenna, driver, and environment; it is a clue, not a location fix.
- Trust scoring and confidence are heuristics. They explain evidence; they do not establish identity or intent.
- A passive sensor cannot verify a device by talking to it. Correlate with your own AP logs and physical observation.

### Extension points

- **New detector:** implement `IDetector` in a new `src/detect/*.cpp`, register it in `detector_registry.cpp`, add rule metadata/overrides, write focused tests, and update the README rule table.
- **New parsed field:** extend the relevant parser in `src/parse/`, include it in the fingerprint or frame event only if it is observable and privacy-safe, and extend parser tests.
- **New output:** implement the output/sink interface, preserve JSONL stdout cleanliness, and test both human and machine routing.
- **New config key:** add it to YAML loading, environment overrides, CLI precedence, mode validation, documentation, and reload behavior explicitly.
- **Validation case:** add or regenerate deterministic offline captures, update `tests/fixtures/validation-suite.json`, refresh golden alerts with `NEWA_UPDATE_VALIDATION_GOLDEN=1`, and extend the validation smoke check. Never use live capture or radio state as a test input.
- **Delivery change:** update the workflow, `docs/RELEASING.md`, and `CHANGELOG.md`; keep the passive-only CI smoke checks intact.

### Build and delivery map

CMake presets define `Debug`, `Release`, `ASan`, `UBSan`, `TSan`, and `Coverage`. Every target is compiled with `-Wall -Wextra -Wpedantic -Wconversion -Werror`. CI runs compiler/build-type matrices, sanitizers, coverage, and sandboxed CLI smoke checks; tagged releases are built from the same presets with archives and checksums. The full procedure is in [`docs/RELEASING.md`](docs/RELEASING.md).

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
- Dashboard HTML and exported/forwarded record files contain the same alert fields, so protect them like JSONL logs. Dashboard and export output files are created with mode `0600`; the dashboard makes no network calls and the integrations have no external egress.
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

Arch packaging builds from the release tarball with `/usr` install paths. A systemd unit is not included in the package, so it can be written manually. Adjust paths and user/group to your system.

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
- Add `--forward-file /var/log/notevilwifianymore/alerts.cef --forward-format cef` or `--forward-syslog /run/newa/syslog.sock` to `ExecStart` for local forwarding. These sinks are startup-only and are not rebuilt by `SIGHUP`; restart to change them.
- Send `SIGHUP` to reload validated configuration without restarting. Invalid configs are rejected and the running pipeline is left unchanged.
- If evidence is enabled, create and protect the evidence directory before starting the service.

---

## Testing

Run the full suite:

```bash
ctest --test-dir build/Release --output-on-failure
```

Expected result in the verified build: **107/107 CTest tests passed** (106 GoogleTest cases plus the packaging `unittest` suite). Phase 4 added 4 dashboard cases and Phase 5 added 8 alert-I/O/integration cases; the previous expected count was 95/95 (94 + 1).

The packaging suite can also be run directly:

```bash
NEWA_REPO_ROOT="$PWD" NEWA_RELEASE_SCRIPT="$PWD/tools/release_artifacts.py" \
  python3 tests/test_packaging.py
```

It checks deterministic archive rebuilds, tar metadata normalization, checksum tampering, unsafe checksum filenames, `SOURCE_DATE_EPOCH` precedence, and `PKGBUILD`/`.SRCINFO` consistency.

CI runs the same suite on GCC/Clang Debug/Release builds, then runs ASan, UBSan, TSan, coverage, sandboxed CLI smoke checks, dashboard/integration smoke checks, and a packaging/install smoke job. See [docs/RELEASING.md](docs/RELEASING.md#ci-workflow) for details.

The suite includes a real `tests/fixtures/sample.pcap` capture (radiotap link type, 67 frames) with two golden files:

- `tests/fixtures/frames.json` is generated independently by `tests/fixtures/generate_fixture.py` and asserts the exact parser output for every frame.
- `tests/fixtures/alerts.json` asserts the exact alert stream produced by replaying the capture through `Pipeline` with the checked-in baseline. The fixture deliberately exercises all 13 detection rules.

To intentionally update the alert golden file after a detection-logic change, run:

```bash
NEWA_UPDATE_GOLDEN=1 ./build/Release/newa_tests \
  --gtest_filter='PcapFixtureTest.ReplayMatchesGoldenAlerts'
```

Review the diff before committing it; do not update the golden file just to make a failing test pass. The Phase 2A golden alert refresh is intentional: client `src`/`dst` values are salted pseudonyms, `trust_score` is populated, and `evidence_ref` remains empty because the golden replay does not enable an evidence ring.

Phase 3C adds three validation golden files under `tests/fixtures/`. Refresh them intentionally after a detector change with:

```bash
NEWA_UPDATE_VALIDATION_GOLDEN=1 ./build/Release/newa_tests \
  --gtest_filter='ValidationSuiteTest.RunsAllCasesAgainstGoldenAlerts'
```

`tests/fixtures/generate_validation_fixtures.py` regenerates the deterministic validation captures, office baseline, and suite manifest. It leaves golden JSONL files for the C++ test to refresh so alert IDs and exact JSON lines always come from the current detector output.

Smoke checks (the JSONL fixture is a real alert-JSONL file; `tests/fixtures/alerts.json` is a pretty-printed golden array and is not a valid `--jsonl` input):

```bash
./build/Release/notevilwifianymore --version
./build/Release/notevilwifianymore monitor --dry-run -i wlan1
./build/Release/notevilwifianymore baseline-diff --left old.json --right new.json
./build/Release/notevilwifianymore query --db /tmp/alerts.sqlite --json
./build/Release/notevilwifianymore scenario --list
./build/Release/notevilwifianymore scenario --name benign --output-dir /tmp/newa-smoke
./build/Release/notevilwifianymore benchmark \
  --baseline tests/fixtures/office-baseline.json \
  --read tests/fixtures/benign-office.pcap --max-alerts 0
./build/Release/notevilwifianymore regression \
  --suite tests/fixtures/validation-suite.json
./build/Release/notevilwifianymore dashboard \
  --jsonl tests/fixtures/attack-regression-alerts.jsonl \
  --output /tmp/newa-smoke/dashboard.html
./build/Release/notevilwifianymore export \
  --jsonl tests/fixtures/attack-regression-alerts.jsonl \
  --format cef --output /tmp/newa-smoke/alerts.cef
./build/Release/notevilwifianymore forward \
  --jsonl tests/fixtures/attack-regression-alerts.jsonl \
  --target file --output /tmp/newa-smoke/forwarded.jsonl
```

Expected version output:

```text
notEvilWifianymore 0.1.0 (passive 802.11 WIDS)
```

The test suite covers radiotap alignment and extended bitmaps, 802.11 header/fixed-body parsing, IE/security fingerprinting (including real big-endian RSN AKM selectors), all 13 detectors, baseline save/load/indexing/clock estimation, alert dedup/cooldown/rate limiting, YAML/environment/CLI precedence, rule overrides, case-insensitive severities, privacy pseudonyms, explainable trust scoring, bounded evidence pcap artefacts, stderr console routing, mode-specific validation, SQLite insert/query/count/prune, read-only and schema-error handling, bounded sinks, history config/CLI options, sandbox config/CLI options, opt-in enforcement in a child process, an end-to-end pcap golden replay, deterministic scenario generation, generated baseline/manifest validation, benign zero-alert replay, mixed-scenario replay across all documented rules, offline benchmark budgets, timestamp-merged multi-adapter replay, validation suite schema rejection, and exact golden validation alerts including drift detection, strict alert-JSON decoding and deduplication/sorting across sources, deterministic CEF/LEEF/Splunk encodings, local file and AF_UNIX forwarding, dashboard CLI parsing, embedded snapshot generation, HTML/JSON escaping, and `0600` output permissions.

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

## FAQ

**Does the tool transmit anything?** No. There is no TX path. It does not inject, replay, probe, deauthenticate, or generate any 802.11 frame.

**Is channel hopping active scanning?** No. It changes the adapter's local receive frequency through `nl80211`. Active scanning means transmitting probe requests; this tool does not.

**Can it crack Wi-Fi passwords or read payloads?** No. It never handles credentials and has no data-payload parser. The optional evidence pcap contains raw captured bytes, but nothing decodes their contents.

**Do I need root?** Live capture and channel control need root or equivalent Linux capabilities. The process can drop privileges after opening handles, and the optional seccomp sandbox can then lock it down. `replay`, `baseline-diff`, `query`, `dashboard`, `export`, and `forward` do not need radio privileges.

**Does it work on Windows or macOS?** No. It is Linux-focused because it depends on libpcap, `nl80211`, and libseccomp.

**Do I need an internet connection?** Not after dependencies are installed. There is no cloud service, account, telemetry, external reputation lookup, webhook, or HTTP egress. Local AF_UNIX syslog forwarding is the only socket-based output and never leaves the host.

**Why do I see no alerts?** Check that the adapter is in monitor mode, you are listening on the right band/channel, the baseline contains your own SSIDs, and thresholds are not too high. Run `--dry-run`, then replay a saved capture to separate radio problems from detection problems.

**Why are client addresses shown as `client-xxxxxxxxxxxxxxxx`?** That is a salted pseudonym protecting client hardware identifiers by default. BSSIDs remain readable because they identify infrastructure. Use `--raw-macs` only in a controlled investigation.

**What is in an evidence pcap?** Original captured frames from a bounded ring, referenced by an alert. Because those bytes may include data frames, keep the directory restricted. Evidence is off by default.

**Does `SIGHUP` reload everything?** No. It reloads validated detector, alert, privacy, rule, and evidence settings. Interfaces, capture handles, hopper settings, JSONL destination, SQLite history, runtime forwarding sinks, privilege drop, and seccomp state require a restart.

**What if the sandbox blocks something?** If you enabled the sandbox, installation is fail-closed and denied calls return `EPERM`. Investigate with `strace -f`, report the syscall, and do not widen the fixed profile locally without review. See [Sandbox](#sandbox).

**Can I query history while monitoring?** Yes. `query` opens the database read-only and never starts capture. It writes JSONL to stdout only with `--json`; logs stay on stderr.

**Does replay support pcapng?** Yes. `replay` supports classic pcap and pcapng files with radiotap or raw 802.11 link types.

**Do `benchmark` and `regression` open a radio?** No. They read capture files only. Multiple `-r/--read` captures are merged by timestamp to model multiple adapters; no live pcap handle, interface, or channel control is used.

**Can I use my own captures for validation?** Yes, preferably redacted. Point a suite manifest at your own offline captures and use a non-production salt. Do not commit raw client identifiers, credentials, or payload-bearing captures; see [Validation suite](#validation-suite).

**Can I monitor multiple adapters?** Yes. Repeat `-i`, or list several `interfaces:` in YAML. Each interface gets its own capture ring and optional evidence ring.

**Is there a dashboard or SIEM connector?** There is a file-only dashboard: `dashboard` writes a self-contained HTML snapshot with embedded JSON, inline CSS/JS, and a browser reload interval; it does not run a server. For SIEM-style pipelines, `export` writes JSONL/CEF/LEEF/Splunk records and `forward` targets a local file or an AF_UNIX syslog socket. There are no HTTP, webhook, or network egress connectors, and no TX path.

**Where do I report a bug or a vulnerability?** Use the issue forms for bugs and questions. Report vulnerabilities privately through [SECURITY.md](SECURITY.md), never in a public issue.

---

## Glossary

| Term | Plain meaning in this project |
|---|---|
| WIDS | Wireless intrusion detection system: it observes and alerts, rather than blocking. |
| AP | Access point — the device that normally advertises your Wi-Fi network. |
| SSID | The human-readable network name, such as `Home`. |
| BSSID | The AP's hardware-style address, usually its MAC address; used to tell APs apart. |
| Beacon | A management frame an AP periodically sends to announce its network. |
| Probe request | A client's request to find APs. The sensor only listens for these; it never sends them. |
| Probe response | An AP's answer to a probe request, often revealing SSID and security details. |
| Deauthentication / disassociation | Management frames that tear down a client session; abuse is tracked by `DA-001`..`DA-005`. |
| Monitor mode | A Wi-Fi adapter mode that receives frames without joining a network. |
| Radiotap | Metadata attached to captured frames, such as frequency and received signal strength. |
| RSSI | Received signal strength in dBm; a relative clue, not a precise distance. |
| Channel / frequency | The slice of spectrum being observed, for example channel 6 / 2437 MHz. |
| Information element (IE) | A structured field in a management frame describing capabilities such as security or supported rates. |
| Fingerprint | A compact summary of IE/rate/capability fields used to notice changes in an AP. |
| TSF | Timing synchronisation information in beacons; its slope helps detect clock mismatches. |
| pcap / pcapng | Standard capture-file formats that `replay` can read and evidence can write. |
| JSONL | JSON Lines: one complete JSON object per line, suitable for logs and pipelines. |
| False-positive benchmark | An offline replay of benign captures that measures alerts against an allowed budget. |
| Validation suite | A manifest of offline captures, baselines, expectations, and golden alert files. |
| Multi-adapter merge | Deterministic timestamp ordering of several capture files to test multi-radio analysis without opening radios. |
| SQLite history | An optional local database of emitted alerts; it stores no payloads or credentials. |
| Dashboard snapshot | A self-contained local HTML file with embedded JSON and inline CSS/JS; the browser reloads the file for a fresh view. |
| Integration record | A deterministic encoding of an alert as JSONL, CEF, LEEF, or Splunk text for local tooling. |
| Local syslog forwarding | Alert records sent as `<PRI>`-framed AF_UNIX datagrams; no network socket or DNS is used. |
| Seccomp | A Linux syscall filter used here as an opt-in, fixed allowlist after privileged setup. |
| Severity | Operator priority of an alert: `INFO`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. |
| Confidence | The heuristic's stated strength for a rule match, from `0.0` to `1.0`. |
| Trust score | A 0..100 explanation of how closely an AP matches the learned baseline; not a verdict. |
| Dedup / cooldown | Controls that suppress repeated alerts from the same situation or rule. |
| `SIGHUP` | A signal that asks `monitor` to reload validated configuration without restarting. |

---

## Roadmap

Phase 5 adds file-only alert integrations and startup-only live forwarding on top of the Phase 4 HTML dashboard, without changing the passive detection core. Later phases are expected to add:

- Additional operator-supplied, redacted regression captures and scenario variants.
- Packaging for additional distributions and service units/man pages.
- Further local-only export formats or log shipper adapters driven by operator demand.

Non-goals remain constant: no TX, no injection, no credential recovery, no offensive tooling, no dashboard server, and no external network egress.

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
| History schema version | `1` |
| Dashboard snapshot schema | `1` |
| Integration format names | `jsonl`, `cef`, `leef`, `splunk` |
| Local syslog framing | `<PRI>` + selected record, AF_UNIX `SOCK_DGRAM` |
| Scenario manifest schema | `1` |
| Validation suite manifest schema | `1` |

Keeping these names consistent makes logs, dashboards, packages, and detector IDs easy to correlate. All dashboards and integration records still carry alert schema `1.0` fields with unchanged key order.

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
