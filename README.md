# notEvilWifianymore

**A strictly passive 802.11 wireless intrusion detection system (WIDS) for people who want to know when someone is impersonating, jamming, or cloning their Wi-Fi — without ever becoming a transmitter themselves.**

`notEvilWifianymore` listens to the air, learns what your own access points normally look like, and raises alerts when observed frames contradict that baseline. It is a defensive observer: **no injection, no replay, no deauthentication, no credential cracking, no TX of any kind.**

> **Legal and ethical use:** only monitor networks you own or are explicitly authorised to observe. Radio law varies by country; passive listening is usually treated differently from active scanning, but you are responsible for complying with local rules.

- Repository: <https://github.com/dolukadehiterstut/notEvilWifianymore.git>
- Binary / CLI: `notevilwifianymore`
- Version: `0.1.0` (Phase 1)
- Language: C++17
- Alert schema: `1.0`
- Default baseline path: `/etc/notevilwifianymore/baseline.json`

---

## Table of contents

- [What this is (and is not)](#what-this-is-and-is-not)
- [Phase 1 status](#phase-1-status)
- [Quick start for standard users](#quick-start-for-standard-users)
- [Build from source](#build-from-source)
- [Command-line reference](#command-line-reference)
- [Configuration](#configuration)
- [Environment variables](#environment-variables)
- [Baselines](#baselines)
- [Alerts and JSONL output](#alerts-and-jsonl-output)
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

---

## What this is (and is not)

### It does

- Put a Wi-Fi adapter into **monitor mode** and sniff frames passively.
- Parse radiotap metadata, 802.11 frame headers, management frames, and information elements (IEs).
- Learn a **baseline** of your own APs: BSSIDs, SSIDs, channels, security posture, beacon fingerprints, RSSI range, and TSF clock behaviour.
- Detect evil twins, KARMA/MANA behaviour, beacon floods, BSSID cloning, and deauthentication/disassociation abuse.
- Emit human-readable console alerts and versioned **JSON Lines** records.
- Optionally drop root privileges after opening capture and channel-control handles.

### It does not

- Send **any** 802.11 frame. There is no TX path in the codebase.
- Inject, replay, forge deauthentication frames, or run crackers.
- Decode or store data-payload contents such as credentials.
- Scan by probing; it does not transmit probe requests.
- Provide a dashboard, database query layer, evidence ring buffer, or packagers yet — those are later phases.

### Why "listen-only" matters

An evil-twin or deauth detector must observe frames; it does not need to transmit. Keeping the tool receive-only reduces both legal risk and the chance that the sensor itself becomes the thing an incident responder has to explain. Channel hopping changes the **local receive frequency** via `nl80211`; it does not put frames on the air.

---

## Phase 1 status

Phase 1 is the complete defensive core:

| Area | Included in Phase 1 |
|---|---|
| Build | CMake >= 3.16, presets, strict warnings (`-Wall -Wextra -Wpedantic -Wconversion -Werror`) |
| Parsers | Radiotap, 802.11 management/control/data classification, IE/security parsing |
| Capture | libpcap multi-interface capture, bounded SPSC rings |
| Radio tuning | libnl-3/genl `nl80211` channel hopper with optional adaptive dwell |
| Learning | Baseline learner, JSON save/load, baseline diff |
| Detection | ET-001..ET-008 and DA-001..DA-005 |
| Alerting | Dedup, per-rule cooldown, global rate limit, severity filter |
| Output | Console view + JSON Lines file/stdout |
| CLI | `learn`, `monitor`, `replay`, `baseline-diff`, `--dry-run` |
| Tests | GoogleTest suite (53 tests) plus a real pcap golden replay |

Not included yet: SQLite persistence/querying, `rules.yaml` severity overrides, seccomp sandbox, scenario generator, dashboard, packaging, and `docs/ARCHITECTURE.md`.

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

Use a config file or environment variable; the JSONL path can be a file or `-` for stdout:

```bash
NEWA_JSON_LOG=/var/log/notevilwifianymore/alerts.jsonl \
  sudo ./build/Release/notevilwifianymore monitor -i wlan0
```

Or in YAML:

```yaml
json_log: /var/log/notevilwifianymore/alerts.jsonl
```

Then pass `-c /etc/notevilwifianymore/config.yaml`.

> **Phase 1 caveat:** the CLI flag `--json-log` is parsed but is not connected to the output pipeline yet. Use `json_log:` in YAML or `NEWA_JSON_LOG` instead. `NEWA_JSON_LOG=-` writes JSONL to stdout, but the startup banner also goes to stdout, so prefer a file for clean machine parsing.

### 5. Compare two baselines

```bash
./build/Release/notevilwifianymore baseline-diff \
  --left /etc/notevilwifianymore/baseline.old.json \
  --right /etc/notevilwifianymore/baseline.json
```

Output lines are `ADDED`, `REMOVED`, or `CHANGED`, followed by a summary.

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
| GoogleTest | Tests | Found on system or fetched v1.14.0 |

Debian/Ubuntu example:

```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build pkg-config \
  libpcap-dev libnl-3-dev libnl-genl-3-dev libyaml-cpp-dev nlohmann-json3-dev
```

Fedora example:

```bash
sudo dnf install -y gcc-c++ cmake ninja-build pkgconf-pkg-config \
  libpcap-devel libnl3-devel yaml-cpp-devel json-devel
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

The binary is written to `build/Release/notevilwifianymore`.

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

`--version` works anywhere. `--help-all` shows help for every subcommand.

### Common options

These are accepted by `learn`, `monitor`, `replay`, and `baseline-diff`.

| Option | Meaning |
|---|---|
| `-i, --interface IFACE` | Capture interface; repeatable. Monitor mode required for live modes. |
| `-c, --config PATH` | YAML configuration file. Not auto-loaded; pass it explicitly. |
| `--baseline PATH` | Baseline JSON path; overrides config/env. |
| `--channels MHz` | Capture frequency in MHz; repeatable. Overrides YAML list. |
| `--band BAND` | `2.4`, `5`, `6`, or `all`. |
| `--dwell-ms N` | Channel dwell time, 1..5000 ms. Default 250. |
| `--lock-channel` | Do not hop; stay on the current/selected channel. |
| `--adaptive-dwell` | Stay longer on busy channels, capped at 1200 ms in the hopper. |
| `--json-log` | Parsed in Phase 1, but not wired to output. Use `NEWA_JSON_LOG` or YAML. |
| `--syslog` | Also send log messages to syslog under `notevilwifianymore`. |
| `--db PATH` | SQLite path; reserved for later phases, overrides `database:`. |
| `--evidence-dir DIR` | Evidence directory; reserved for later phases. |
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

Replay supports radiotap link type `127` and raw 802.11 link type `105`. Packets larger than 4096 bytes are skipped.

> **Phase 1 caveat:** shared configuration validation currently requires at least one `-i/--interface` even for `replay`. Pass any placeholder interface name, for example `replay -i replay -r capture.pcapng`.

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
./build/Release/notevilwifianymore replay -i replay \
  -r /tmp/capture.pcapng \
  --baseline /etc/notevilwifianymore/baseline.json
```

---

## Configuration

Configuration is YAML and is only read when you pass `-c/--config`. There is no implicit `/etc/...` config auto-discovery in Phase 1.

### Complete annotated example

```yaml
# /etc/notevilwifianymore/config.yaml

# Interfaces used by learn/monitor. Repeat with -i on the CLI if preferred.
interfaces:
  - wlan0

# Baseline learned by the `learn` subcommand.
baseline: /etc/notevilwifianymore/baseline.json

# Reserved for later phases; accepted but not yet used.
database: /var/lib/notevilwifianymore/history.sqlite

# JSON Lines alert destination. Use "-" for stdout.
# The CLI --json-log flag is not connected in Phase 1.
json_log: /var/log/notevilwifianymore/alerts.jsonl

# Reserved for later phases; accepted but not yet used.
evidence_dir: /var/lib/notevilwifianymore/evidence

# Optional spdlog file. Empty means no file sink.
log_file: /var/log/notevilwifianymore/notevilwifianymore.log

# Empty means learn every SSID heard.
learn_ssids:
  - Home

# Salt for the derived client_id field. Change this in deployments.
client_salt: notevilwifianymore

capture:
  # all, 2.4, 5, or 6.
  band: all

  # Explicit frequencies in MHz. Empty means derive from band.
  # Example: [2412, 2437, 2462, 5180, 5745]
  channels: []

  # Dwell time per channel in milliseconds.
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

  # DA-001/DA-004: deauth rate and window.
  deauth_rate_threshold: 6
  deauth_window_ms: 1000

  # DA-005: burst size and deauth-to-rogue-AP correlation window.
  deauth_burst_threshold: 8
  correlation_window_ms: 10000

alerts:
  # Suppress identical rule+BSSID+SSID+src+dst alerts inside this window.
  dedup_window_ms: 5000

  # Minimum spacing between alerts from the same rule.
  rule_cooldown_ms: 2000

  # Hard ceiling for emitted alerts per minute.
  global_rate_per_minute: 120

  # Accepted for forward compatibility but forced to INFO in Phase 1.
  minimum_severity: INFO
```

### Compiled-only defaults

These detector/alert limits exist in Phase 1 but are not yet read from YAML:

| Setting | Default | Effect |
|---|---:|---|
| `sequence_backstep_threshold` | 32 | ET-005 discontinuity tolerance |
| `sequence_anomaly_count` | 4 | ET-005 anomalies before alerting |
| `sequence_window_ms` | 5000 | ET-005 correlation window |
| `maximum_tracked_entries` | 4096 | Per-detector memory cap |
| `prune_batch` | 512 | Entries removed per pruning step |
| `alerts.maximum_tracked_keys` | 4096 | Dedup-state memory cap |

### Validation rules

`--dry-run` and normal startup reject configurations where:

- No interface is configured (except for `baseline-diff`).
- The baseline path is empty.
- `capture.dwell_ms` is outside `10..5000` when loaded from YAML.
- Deauth thresholds are zero.
- Evil-twin thresholds are zero.
- The alert dedup key cap is zero.

Note that the CLI option parser initially accepts `--dwell-ms` values from `1..5000`, but final validation still enforces `10..5000`, so the effective range is `10..5000`.

---

## Environment variables

Environment overrides are applied **after** YAML loading and **before** explicit CLI path overrides.

| Variable | Overrides | Purpose |
|---|---|---|
| `NEWA_BASELINE` | `baseline:` | Baseline JSON path |
| `NEWA_DB` | `database:` | Reserved SQLite path |
| `NEWA_JSON_LOG` | `json_log:` | JSONL destination; `-` means stdout |
| `NEWA_EVIDENCE_DIR` | `evidence_dir:` | Reserved evidence directory |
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
| `bssid` | string | Claimed/observed BSSID |
| `ssid` | string | Observed SSID, when available |
| `src` | string | Address 2 from the frame |
| `dst` | string | Address 1 from the frame |
| `rssi_dbm` | integer | Signal strength from radiotap, or -128 |
| `trust_score` | integer | Reserved in Phase 1; currently -1 |
| `explanation` | string | Human-readable reason, often with concrete values |
| `evidence_ref` | string | Reserved in Phase 1; currently empty |
| `recommended_action` | string | Operator guidance |

Illustrative line (ID shortened for readability):

```json
{"schema_version":"1.0","id":"newa-1f3a9c2b7d4e5a60","rule":"DA-005","severity":"CRITICAL","confidence":0.95,"timestamp":1767000000123,"channel":6,"band":"2.4","bssid":"00:11:22:33:44:55","ssid":"Home","src":"00:11:22:33:44:55","dst":"ff:ff:ff:ff:ff:ff","rssi_dbm":-42,"trust_score":-1,"explanation":"Deauthentication burst against SSID 'Home' was followed 820 ms later by unlearned BSSID de:ad:be:ef:00:01 advertising the same SSID","evidence_ref":"","recommended_action":"Treat as an active evil-twin attack: verify the legitimate AP, warn affected clients and investigate the rogue transmitter."}
```

### Alert pipeline controls

`AlertManager` applies, in order:

1. Severity filter (`minimum_severity`, currently `INFO`).
2. Dedup on `rule + bssid + ssid + src + dst` for `dedup_window_ms`.
3. Per-rule cooldown for `rule_cooldown_ms`.
4. Global rate limit of `global_rate_per_minute` emitted alerts per rolling minute.
5. Sink delivery to console and/or JSONL.

Counters for generated, emitted, deduplicated, cooled-down, rate-limited, and severity-filtered alerts are maintained internally and reported after `replay`.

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
                  (dedup / cooldown / rate limit)
                                     v
                         AlertSinkAdapter -> IOutput
                              |                 |
                         ConsoleOutput      JsonlOutput
```

### Threading and memory

- One pcap reader thread per configured interface.
- One analysis thread pops packets from bounded single-producer/single-consumer rings.
- One hopper thread tunes frequencies with `nl80211`.
- Packets are fixed 4096-byte slots; the default ring capacity is 2048, about 8 MiB per interface.
- Detector state is pruned on tick and capped; alert dedup state is capped and evicts oldest keys.
- No allocation occurs in the SPSC push/pop hot path itself.

### Privilege model

1. Process starts with enough privilege to open pcap handles and resolve/set nl80211 channels.
2. Capture and hopper handles are opened.
3. If `NEWA_DROP_UID` and `NEWA_DROP_GID` are set, the process uses `PR_SET_KEEPCAPS`, clears supplementary groups, then calls `setgid`/`setuid`.
4. Capture threads start and analysis begins.

Without the environment variables, no privilege drop occurs. A service manager should supply ambient capabilities (`CAP_NET_RAW`, `CAP_NET_ADMIN`) if you use a non-root unit.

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

- BSSIDs are network infrastructure identifiers and are included in alerts because they are needed for investigation.
- A derived `client_id` is computed with `pseudonymize_mac()` using `client_salt`.
- **Important Phase 1 caveat:** alert `src` and `dst` fields currently contain the raw observed MAC addresses from the frame. Treat JSONL output as sensitive access-log data and restrict file permissions.
- No data-payload contents are parsed, logged, or written to disk.
- No packets are written to pcap files by the application; capture files are only read by `replay`.
- `evidence_ref` and `trust_score` are placeholders in Phase 1 and contain no evidence artefacts yet.

Suggested hardening:

```bash
sudo install -d -m 0750 /etc/notevilwifianymore /var/log/notevilwifianymore
sudo touch /var/log/notevilwifianymore/alerts.jsonl
sudo chmod 0640 /var/log/notevilwifianymore/alerts.jsonl
sudo chown root:adm /var/log/notevilwifianymore/alerts.jsonl
```

Never commit credentials, tokens, or sudo passwords to the repository. If a secret has been shared in chat or pasted into a config, rotate it.

---

## Operations / service example

Phase 1 does not ship packaging, but a systemd unit can be written manually. Adjust paths and user/group to your system.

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
- Use `--syslog` or `log_file:` for operational logs; keep JSONL separate for machine parsing.

---

## Testing

Run the full suite:

```bash
ctest --test-dir build/Release --output-on-failure
```

Expected result in the verified build: **53/53 tests passed**.

The suite includes a real `tests/fixtures/sample.pcap` capture (radiotap link type, 67 frames) with two golden files:

- `tests/fixtures/frames.json` is generated independently by `tests/fixtures/generate_fixture.py` and asserts the exact parser output for every frame.
- `tests/fixtures/alerts.json` asserts the exact alert stream produced by replaying the capture through `Pipeline` with the checked-in baseline. The fixture deliberately exercises all 13 Phase 1 rules.

To intentionally update the alert golden file after a detection-logic change, run:

```bash
NEWA_UPDATE_GOLDEN=1 ./build/Release/newa_tests \
  --gtest_filter='PcapFixtureTest.ReplayMatchesGoldenAlerts'
```

Review the diff before committing it; do not update the golden file just to make a failing test pass.

Smoke checks:

```bash
./build/Release/notevilwifianymore --version
./build/Release/notevilwifianymore monitor --dry-run -i wlan1
./build/Release/notevilwifianymore baseline-diff --left old.json --right new.json
```

Expected version output:

```text
notEvilWifianymore 0.1.0 (passive 802.11 WIDS)
```

The test suite covers radiotap alignment and extended bitmaps, 802.11 header/fixed-body parsing, IE/security fingerprinting (including real big-endian RSN AKM selectors), all 13 detectors, baseline save/load/indexing/clock estimation, alert dedup/cooldown/rate limiting, YAML/environment configuration, and an end-to-end pcap golden replay.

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
| JSONL mixed with banner/logs | `NEWA_JSON_LOG=-` writes alerts to stdout alongside other output | Use a file path instead |
| Too many duplicate alerts | Dedup/cooldown too short | Increase `alerts.dedup_window_ms` and `rule_cooldown_ms` |
| `ET-004` after firmware upgrade | Legitimate IE fingerprint change | Re-learn the baseline for that SSID |
| `ET-008` in a dense area | Many real APs | Raise `beacon_flood_bssids/ssids` |

Useful inspection commands:

```bash
iw dev
iw dev wlan0 info
ip link show wlan0
capsh --print | grep -E 'cap_net_(raw|admin)'
```

---

## Roadmap

Phase 1 ends at a reliable, passive detection core. Later phases are expected to add:

- SQLite event history and a query/export layer (the `database:` key is already reserved).
- Evidence ring buffer referenced by `evidence_ref`.
- `rules.yaml` with real per-rule severity and enable/disable controls.
- libseccomp sandbox profile.
- Deterministic scenario generator and larger regression captures.
- `docs/ARCHITECTURE.md` with extended threat-modelling notes.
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

## Contributing

When changing detection logic:

1. Keep the tool strictly receive-only.
2. Add or update a GoogleTest case for the rule you touch.
3. Avoid raw client identifiers in new alert fields unless operationally essential.
4. Preserve the `newa-` ID prefix and schema versioning rules.
5. Run the full build and `ctest` before submitting a change.

Bug reports are most useful when they include the CLI mode, YAML config with secrets removed, sanitised version output, and relevant log lines.
