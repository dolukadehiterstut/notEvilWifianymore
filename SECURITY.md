# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |
| `< 0.1` | No |

Security fixes are developed on `main` and included in the next patch release. The package version is defined in `CMakeLists.txt`; alert schema `1.0`, baseline schema `1.0`, SQLite history schema `1`, scenario manifest schema `1`, and validation suite manifest schema `1` are versioned separately.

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
- Minimal reproduction steps using offline `replay`, `benchmark`, or `regression` where possible.
- Observed impact and expected behavior.
- Any sanitizer output, logs, or fixture changes needed to reproduce it.

Please remove secrets, client salts, raw client identifiers, and unnecessary capture data before sharing artifacts.

## In scope

- Memory-safety or undefined behavior in radiotap, 802.11, IE, baseline, or history parsing.
- Input validation bypasses in YAML configuration, rule overrides, CLI flags, environment variables, scenario manifests, or validation suite manifests.
- Privilege-drop, `PR_SET_NO_NEW_PRIVS`, or libseccomp policy weaknesses.
- SQLite handling issues such as SQL injection, unsafe file permissions, or unbounded growth.
- Privacy regressions that expose raw client MACs or payload-derived data when pseudonymization is expected.
- Release or CI problems that could publish tampered or unverifiable artifacts.

## Out of scope

- Feature requests and general usage questions; use the issue templates instead.
- Requests to add TX, injection, replay generation, deauthentication generation, active probing, credential cracking, or payload parsing. These are permanent non-goals.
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

The project is receive-only. Any change that introduces a transmit path, active scan, injected or generated management frame, credential decoder, or data-payload parser will be rejected. Channel hopping changes only the local receive frequency through `nl80211`; it does not generate 802.11 frames.
