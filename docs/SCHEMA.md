# Data schemas

## Alert JSON Lines schema `1.0`

The alert schema version remains `"1.0"` in Phase 2A. No alert fields were added, removed, or renamed. Phase 2A populated two fields that already existed: `trust_score` and `evidence_ref`.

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

## Baseline JSON schema `1.0`

The baseline schema is also unchanged. A baseline contains `schema_version`, `generated_at`, and `access_points`. Each access point records BSSID, SSID, frequencies/channels, security, fingerprint, features, RSSI range, beacon count, TSF clock estimate, mobility domain, vendor OUIs, hidden flag, and PMF capability/requirement.

The baseline is an input to passive comparison. It is not modified during monitoring; only `learn` writes it.

## Golden fixture note

`tests/fixtures/alerts.json` was regenerated for Phase 2A. The intentional changes are:

- client `src` and `dst` values are salted pseudonyms
- `trust_score` is populated with real explainable scores
- `evidence_ref` remains empty because the golden replay does not enable an evidence ring
- the schema version remains `"1.0"`
