# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |
| `< 0.1` | No |

Security fixes are developed on `main` and included in the next patch release. The package version is defined in `CMakeLists.txt`; alert schema `1.0`, baseline schema `1.0`, SQLite history schema `1`, dashboard snapshot schema `1`, scenario manifest schema `1`, and validation suite manifest schema `1` are versioned separately. Integration records (`jsonl`, `cef`, `leef`, `splunk`) are local encodings of alert schema `1.0`; local syslog framing is `<PRI>` plus the selected record.

## Verifying a release

Download the release archives and `SHA256SUMS.txt` from the same GitHub release, then run `sha256sum -c SHA256SUMS.txt` in that directory. The source archive is byte-reproducible from its tagged commit; the binary archive identifies the published GCC build and is toolchain-dependent.

Arch users should also confirm that the `sha256sums` entry in `packaging/arch/PKGBUILD` matches the published source archive. The AUR recipe cross-checks `SHA256SUMS.txt` during `prepare()` and builds only from the release tarball. Report a mismatch before installing or opening a security issue.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
[security advisory form](https://github.com/dolukadehiterstut/notEvilWifianymore/security/advisories/new).
Do not open a public issue for an undisclosed vulnerability. If private reporting is unavailable, contact the repository maintainers through GitHub at <https://github.com/dolukadehiterstut>.

A useful report includes:

- Affected version or commit.
- CLI mode and relevant redacted configuration.
- Minimal reproduction steps using offline `replay`, `benchmark`, `regression`, `dashboard`, `export`, or `forward` with redacted inputs where possible.
- Observed impact and expected behavior.
- Any sanitizer output, logs, or fixture changes needed to reproduce it.

Please remove secrets, client salts, raw client identifiers, and unnecessary capture data before sharing artifacts.

## In scope

- Memory-safety or undefined behavior in radiotap, 802.11, IE, baseline, or history parsing.
- Input validation bypasses in YAML configuration, rule overrides, CLI flags, environment variables, scenario manifests, or validation suite manifests.
- Privilege-drop, `PR_SET_NO_NEW_PRIVS`, or libseccomp policy weaknesses.
- SQLite handling issues such as SQL injection, unsafe file permissions, or unbounded growth.
- Dashboard escaping bugs (HTML or embedded JSON), unsafe output permissions, external URL/script/font injection, or any dashboard listener/server socket.
- Local integration issues: non-deterministic or schema-mismatched records, unsafe output permissions, path confusion, strict-alert-decoder bypasses, AF_UNIX misuse, or any HTTP/webhook/DNS/`AF_INET`/`AF_INET6` egress from `export`, `forward`, or live forwarding.
- Privacy regressions that expose raw client MACs or payload-derived data when pseudonymization is expected.
- Release or CI problems that could publish tampered or unverifiable artifacts.

## Out of scope

- Feature requests and general usage questions; use the issue templates instead.
- Requests to add TX, injection, replay generation, deauthentication generation, active probing, credential cracking, or payload parsing. These are permanent non-goals.
- Requests to add external network egress, HTTP/webhook/DNS clients, `AF_INET`/`AF_INET6` forwarding, a hosted dashboard, or a dashboard listening socket. Local files, stdout, and AF_UNIX syslog are the supported outputs.
- Vulnerabilities that require deliberately enabling `--raw-macs`, evidence capture, or an unsafe filesystem layout without a resulting privilege or privacy boundary violation.
- Issues in third-party dependencies before a fix or mitigation is available; report them upstream and open a tracking issue here if relevant.
- Legal or regulatory advice about monitor-mode use.

## Response expectations

- We aim to acknowledge a report within seven days.
- High-severity reports are prioritized for a fix or mitigation within 30 days when reproducible.
- Fixes include regression tests and documentation updates whenever practical.
- Disclosure is coordinated with the reporter; please allow time for a release before public discussion.
- Reporters are credited in the release notes or changelog unless they prefer anonymity.

## Safe-harbor note

Security research on this project must remain passive and defensive. Do not use the sensor, fixtures, validation captures, or a test network to transmit frames, attack third-party networks, or recover credentials. Reports based on redacted offline captures and local test setups are preferred and are most useful to maintainers.

## Security design invariants

The project is receive-only and local-only. Any change that introduces a transmit path, active scan, injected or generated management frame, credential decoder, data-payload parser, external network call, HTTP/webhook/DNS client, `AF_INET`/`AF_INET6` egress, or dashboard listening socket will be rejected. Channel hopping changes only the local receive frequency through `nl80211`; it does not generate 802.11 frames. Dashboard snapshots and integration records contain alert data only and are written to restricted local files or an AF_UNIX syslog socket.
