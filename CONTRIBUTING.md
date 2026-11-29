# Contributing

Thanks for helping improve `notEvilWifianymore`. This is a defensive, receive-only WIDS, so contribution scope is intentionally narrower than a general wireless project.

## Ground rules

- **Passive and local only:** no TX path, injection, replay generation, deauthentication generation, active probing, credential cracking, or data-payload parsing; no external network calls, dashboard server, HTTP/webhook/DNS, or `AF_INET`/`AF_INET6` egress. AF_UNIX local syslog is the only socket-based output.
- **Privacy by default:** client MACs stay salted pseudonyms unless a user explicitly opts into raw identifiers.
- **Schema discipline:** preserve alert schema `1.0` and its key order, baseline schema `1.0`, history schema `1`, and dashboard snapshot schema `1` unless a version bump is part of the proposed change. Integration formats (`jsonl`, `cef`, `leef`, `splunk`) are local encodings of alert `1.0` fields, not new alert fields or schemas.
- **No placeholders:** production code must be complete, tested, and documented. Avoid TODOs, stubs, and speculative APIs.
- **Responsible disclosure:** report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Getting started

Install the dependencies listed in the README, then build and test before changing code:

```bash
git clone https://github.com/dolukadehiterstut/notEvilWifianymore.git
cd notEvilWifianymore
cmake --preset Release
cmake --build --preset Release --parallel
ctest --test-dir build/Release --output-on-failure
```

The expected Release result is **107/107 CTest tests passed** (106 GoogleTest cases plus the packaging `unittest` suite). The previous expected count was 95/95 (94 + 1); Phase 4 added 4 dashboard cases and Phase 5 added 8 alert-I/O/integration cases. If you intentionally change the test count or a golden file, explain it in the pull request and `CHANGELOG.md`.

## Development workflow

1. Open or find an issue using the appropriate template.
2. Create a focused branch from `main`, such as `fix/ie-bounds-check` or `feat/passive-rule-et009`.
3. Make small commits with imperative subjects, for example `fix: reject oversized radiotap length`.
4. Add or update tests in `tests/` for every behavior change.
5. Update `README.md`, the relevant file under `docs/`, and `CHANGELOG.md`.
6. Push the branch to your fork and open a pull request using the template checklist.

## Required checks

Run these locally before requesting review:

| Check | Command |
|---|---|
| Strict Release build | `cmake --preset Release && cmake --build --preset Release --parallel` |
| Full test suite | `ctest --test-dir build/Release --output-on-failure` |
| Address/undefined sanitizers | `cmake --preset ASan && cmake --build --preset ASan --parallel && ctest --test-dir build/ASan --output-on-failure` |
| Thread sanitizer | `cmake --preset TSan && cmake --build --preset TSan --parallel && ctest --test-dir build/TSan --output-on-failure -E 'SandboxTest\.EnforcesPolicyInChild'` |
| Coverage | `cmake --preset Coverage && cmake --build --preset Coverage --parallel && ctest --test-dir build/Coverage --output-on-failure` |
| Offline validation smoke | `./build/Release/notevilwifianymore benchmark -b tests/fixtures/office-baseline.json -r tests/fixtures/benign-office.pcap --max-alerts 0 && ./build/Release/notevilwifianymore regression -s tests/fixtures/validation-suite.json` |
| Dashboard smoke | `./build/Release/notevilwifianymore dashboard --jsonl tests/fixtures/attack-regression-alerts.jsonl --output /tmp/newa-dashboard.html && grep -q 'newa-data' /tmp/newa-dashboard.html` |
| Integration smoke | `./build/Release/notevilwifianymore export --jsonl tests/fixtures/attack-regression-alerts.jsonl --format cef --output /tmp/alerts.cef && ./build/Release/notevilwifianymore forward --jsonl tests/fixtures/attack-regression-alerts.jsonl --target file --output /tmp/forwarded.jsonl` |
| Packaging tests | `NEWA_REPO_ROOT="$PWD" NEWA_RELEASE_SCRIPT="$PWD/tools/release_artifacts.py" python3 tests/test_packaging.py` |
| Release artefacts | `python3 tools/release_artifacts.py build --version 0.1.0 --commit HEAD --source-date-epoch "$(tr -d '[:space:]' < RELEASE_DATE_EPOCH)" --binary build/Release/notevilwifianymore --output-dir /tmp/newa-artifacts` followed by `verify --expect` for both archives |
| Workflow syntax | `actionlint` if `.github/workflows/` changed |

The full CI workflow runs a GCC/Clang Debug/Release matrix with the full 107-test CTest suite, sanitizer jobs, a coverage job, sandboxed CLI smoke checks, offline scenario and validation smoke checks, dashboard and integration smoke checks, and a packaging/install smoke job. See [docs/RELEASING.md](docs/RELEASING.md) for details.

## Packaging changes

- Any change to a file included in the source tarball requires a new pinned source hash in `packaging/arch/PKGBUILD` and `packaging/arch/.SRCINFO`.
- AUR metadata under `packaging/arch/` is excluded from the tarball; editing it does not change the source hash.
- Keep `PKGBUILD` and `.SRCINFO` in sync with `makepkg --printsrcinfo`; the packaging tests check name, version, source URLs, and checksum entries.
- Never point a release recipe at a mutable branch, working tree, live capture, or radio state. Use the immutable tagged source archive.
- Describe packaging, checksum-format, or install-path changes in `CHANGELOG.md` and `docs/RELEASING.md`.

## Adding or changing a detector

- Keep parsing and detection separate: `src/parse/` interprets frames, `src/detect/` decides whether to alert.
- Register new rules in `src/detect/detector_registry.cpp` and document them in README's detection-rules table.
- Add the rule ID to validation and override handling if thresholds are user-tunable.
- Add a focused GoogleTest case plus a fixture scenario when the rule depends on packet timing or sequence state.
- Preserve the `newa-` alert ID prefix and include concrete observed values in `explanation`.
- Never synthesize or transmit frames to demonstrate a rule; use offline or generated fixtures only.

## Golden fixtures

`tests/fixtures/frames.json` and `tests/fixtures/alerts.json` are exact-output regression fixtures for `tests/fixtures/sample.pcap`. Phase 3C adds `tests/fixtures/validation-suite.json` plus `*-alerts.jsonl` golden files for the benign, multi-adapter, and attack regression cases.

- Do not regenerate them to hide a failing test.
- If a detection or parser change is intentionally reflected in the golden output, refresh only the affected fixture:

  ```bash
  NEWA_UPDATE_GOLDEN=1 ./build/Release/newa_tests \
    --gtest_filter='PcapFixtureTest.ReplayMatchesGoldenAlerts'
  ```

- Refresh Phase 3C validation golden files only after an intentional detection change:

  ```bash
  NEWA_UPDATE_VALIDATION_GOLDEN=1 ./build/Release/newa_tests \
    --gtest_filter='ValidationSuiteTest.RunsAllCasesAgainstGoldenAlerts'
  ```

- Regenerate validation captures, office baseline, and suite manifest with `python3 tests/fixtures/generate_validation_fixtures.py`; golden JSONL is deliberately refreshed by the C++ test, not the Python generator.
- Review the diff line by line and explain it in the pull request.

## Style and review expectations

- C++17 with `-Wall -Wextra -Wpedantic -Wconversion -Werror`; do not suppress warnings without a precise reason.
- Prefer small headers and `.cpp` files with clear ownership of state. New modules follow the existing source map: `src/alert/` for strict alert decoding and shared source loading, `src/dashboard/` for local HTML snapshot generation, and `src/integrations/` for deterministic formats and local forwarding.
- Keep file-only modes file-only: `dashboard`, `export`, and `forward` skip config discovery, signal handlers, sandbox setup, and the live banner; no dashboard server, HTTP client, DNS, or `AF_INET`/`AF_INET6` egress is acceptable.
- Bound all memory and retention paths; reject invalid configuration instead of guessing.
- Keep secrets, raw captures, and personally identifying sample data out of commits.
- Reference the issue being addressed and call out any behavior change that operators need to know about.

## Code of conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). By contributing, you agree to uphold it.
