## Summary

<!-- Describe the passive defensive change and why it is needed. -->

## Type of change

- [ ] Bug fix
- [ ] New defensive detection or parser capability
- [ ] Configuration/CLI improvement
- [ ] Dashboard or integration (dashboard/export/forward) change
- [ ] Build, CI, or release automation
- [ ] Documentation or repository policy
- [ ] Refactor with no behavior change

## Passive-only checklist

- [ ] No TX path, injection, replay generation, deauthentication generation, active probing, credential cracking, or payload parsing was added.
- [ ] No external egress (HTTP/webhook/DNS/`AF_INET`/`AF_INET6`), dashboard server, or listening socket was added; syslog forwarding is AF_UNIX only.
- [ ] Client identifiers remain pseudonymized by default; any new stored field is justified.
- [ ] Alert schema `1.0` key order and dashboard snapshot schema `1` are preserved, or the version change is explained.

## Verification

- [ ] `cmake --preset Release`
- [ ] `cmake --build --preset Release --parallel`
- [ ] `ctest --test-dir build/Release --output-on-failure` passes (107/107 = 106 GoogleTest + 1 packaging, or the expected-count change is explained)
- [ ] New or changed behavior has unit-test coverage
- [ ] Packaging tests pass and pinned AUR checksum was refreshed if source-tarball files changed
- [ ] Installed layout and deterministic release artefacts were checked if build/packaging code changed
- [ ] Offline validation smoke checks pass if detection, parsing, or validation code changed
- [ ] Dashboard smoke passes if HTML generation/escaping changed: `dashboard --jsonl tests/fixtures/attack-regression-alerts.jsonl --output /tmp/dashboard.html` contains `newa-data`
- [ ] Integration smoke passes if export/forwarding changed: JSONL-to-CEF export and JSONL-to-file forward produce local records with no network
- [ ] Golden fixtures were not refreshed unless the behavior change was intentional and reviewed
- [ ] README/docs and `CHANGELOG.md` were updated
- [ ] Workflow YAML was checked with `actionlint` if `.github/workflows/` changed

## Checklist

- [ ] The change is scoped to the problem in the summary.
- [ ] Strict warnings remain clean (`-Wall -Wextra -Wpedantic -Wconversion -Werror`).
- [ ] No secrets, raw captures, or personally identifying sample data were committed.
- [ ] Related issue, if any, is linked below.

Closes #
