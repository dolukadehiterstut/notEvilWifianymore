# Releasing and CI

Phase 3A adds continuous integration and tag-driven release automation around the passive WIDS. Phase 3B adds offline scenario generation and a generation/replay smoke check. Phase 3C adds offline validation benchmarks and regression suites with their own smoke check. Phase 3D adds reproducible release archives, checksum verification, and AUR-ready Arch packaging. Phase 4 adds a file-only dashboard smoke check. Phase 5 adds local export/forwarding smoke checks and startup-only live forwarding. None of these phases changes runtime detection behavior or the project's receive-only boundary.

## CI workflow

`.github/workflows/ci.yml` runs on pushes to `main`, pull requests, and manual dispatch. It contains:

| Job | Purpose |
|---|---|
| `build-test` | GCC/Clang × Debug/Release matrix using CMake presets and the full `ctest` suite |
| `seccomp-smoke` | `--version`, `monitor --dry-run`, `baseline-diff`, offline `replay`, and `query` with `--sandbox` enabled |
| `scenario-smoke` | Offline `scenario --list`, `scenario --name mixed`, and replay of the generated mixed capture |
| `validation-smoke` | Offline benign benchmark, multi-adapter benchmark, and golden `regression --suite` check |
| `dashboard-smoke` | Offline `dashboard --jsonl` generation, HTML file check, and embedded `newa-data` marker check |
| `integration-smoke` | Offline JSONL-to-CEF `export`, JSONL-to-file `forward`, and record checks with no network |
| `packaging-smoke` | Packaging syntax, install layout, deterministic archives, checksum verification, and AUR checksum consistency |
| `sanitizers` | ASan, UBSan, and TSan builds and tests |
| `coverage` | GCov/LCOV data collection, filtered report, and workflow artifact upload |

All builds use the project's strict warning flags. The `build-test` matrix still runs the full CTest suite: 107/107 tests (106 GoogleTest cases plus one packaging `unittest` entry; previously 95/95). Secrets are not required by CI. The in-child seccomp enforcement test is skipped only under sanitizers because sanitizer runtimes make syscalls outside the fixed allowlist; the normal matrix runs it.

## Versioning

- Package version: `project(... VERSION ...)` in `CMakeLists.txt`.
- Human-facing phase history: `CHANGELOG.md`.
- Alert schema: `1.0`; baseline schema: `1.0`; SQLite history schema: `1`; dashboard snapshot schema: `1`; scenario manifest schema: `1`; validation suite manifest schema: `1`.
- Integration record formats: `jsonl`, `cef`, `leef`, `splunk` over alert schema `1.0`; local syslog framing is `<PRI>` + selected record over AF_UNIX.
- Source archive checksum: `packaging/arch/PKGBUILD` and `packaging/arch/.SRCINFO`.

A release tag must be `v` plus the exact CMake project version, for example `v0.1.0`. The release workflow verifies this before publishing.

## Release procedure

1. Confirm `main` is green in CI.
2. Update `CMakeLists.txt` if the package version changes.
3. Add a `CHANGELOG.md` entry describing added, changed, fixed, and non-goal items.
4. Update the version/phase line and any operator-facing notes in `README.md` and `docs/`.
5. If any source-tarball file changed, rebuild the source archive and refresh the pinned AUR checksum:

   ```bash
   python3 tools/release_artifacts.py build \
     --version 0.1.0 --commit HEAD \
     --source-date-epoch "$(tr -d '[:space:]' < RELEASE_DATE_EPOCH)" \
     --output-dir /tmp/newa-release-check
   sha256sum /tmp/newa-release-check/notevilwifianymore-0.1.0-source.tar.gz
   ```

   Copy that hash into `sha256sums` in `packaging/arch/PKGBUILD`, then regenerate `packaging/arch/.SRCINFO` with `makepkg --printsrcinfo > .SRCINFO`. AUR metadata is excluded from the source tarball, so this update does not change the archive hash.
6. Commit the release-preparation changes to `main`.
7. Create and push an annotated tag only when the release is intended:

   ```bash
   git tag -a v0.1.0 -m "notEvilWifianymore 0.1.0"
   git push origin v0.1.0
   ```

8. `.github/workflows/release.yml` then:
   - checks out the tag,
   - verifies the tag against the CMake version,
   - builds and runs the full CTest suite, including packaging tests,
   - runs a sandboxed offline replay smoke check,
   - runs an offline validation benchmark/regression smoke check,
   - runs a local dashboard HTML smoke check and a CEF export/file-forward integration smoke check,
   - builds deterministic source and Linux x86_64 binary archives with `tools/release_artifacts.py`,
   - verifies `SHA256SUMS.txt` for exactly those two artefacts,
   - checks that the pinned AUR source checksum matches the generated archive,
   - uploads those assets as a workflow artifact,
   - creates or updates the GitHub release.

The workflow is idempotent for assets: if the release already exists, it uploads the archives with `--clobber` rather than failing.

## Reproducible artefacts

`tools/release_artifacts.py build` uses `git archive` for the source tarball and normalizes every tar member to sorted names, fixed mtime, UID/GID `0`, and empty user/group names. Gzip headers carry no filename or timestamp. `SOURCE_DATE_EPOCH` is honored in this order: explicit `--source-date-epoch`, then the environment variable, then the commit timestamp. Release automation always passes the tracked `RELEASE_DATE_EPOCH` value explicitly so a PR merge or re-commit cannot change the pinned archive hash. Change the epoch only when intentionally creating a new reproducible release line.

The source archive is byte-reproducible from a commit and epoch. The binary archive is deterministic for a given compiled binary and epoch, but its contents depend on compiler and system libraries; integrate it from `SHA256SUMS.txt`, not by rebuilding it elsewhere.

AUR metadata under `packaging/arch/` is deliberately excluded from the source tarball. This prevents the pinned checksum from referring to a file that contains the checksum itself.

## Arch Linux package

`packaging/arch/PKGBUILD` downloads the tagged source archive and the published `SHA256SUMS.txt`. It pins the source archive hash in `sha256sums` and uses `SKIP` for `SHA256SUMS.txt`; `prepare()` still verifies that the downloaded checksum file contains the pinned source hash. The `check()` phase runs `notevilwifianymore --version`, so no radio or capture interface is required. See [`packaging/arch/README.md`](../packaging/arch/README.md) for installation and update instructions.

## Local reproduction

```bash
cmake --preset Release
cmake --build --preset Release --parallel
ctest --test-dir build/Release --output-on-failure

python3 tools/release_artifacts.py build \
  --version 0.1.0 --commit HEAD \
  --source-date-epoch "$(tr -d '[:space:]' < RELEASE_DATE_EPOCH)" \
  --binary build/Release/notevilwifianymore \
  --output-dir /tmp/newa-artifacts
python3 tools/release_artifacts.py verify \
  --checksums /tmp/newa-artifacts/SHA256SUMS.txt \
  --directory /tmp/newa-artifacts \
  --expect notevilwifianymore-0.1.0-source.tar.gz \
  --expect notevilwifianymore-0.1.0-linux-x86_64.tar.gz

./build/Release/notevilwifianymore replay \
  -r tests/fixtures/sample.pcap \
  --baseline tests/fixtures/baseline.json \
  --sandbox \
  --json-log

rm -rf /tmp/newa-scenario-smoke
./build/Release/notevilwifianymore scenario \
  --name mixed \
  --output-dir /tmp/newa-scenario-smoke \
  --start-us 2000000
./build/Release/notevilwifianymore replay \
  -r /tmp/newa-scenario-smoke/mixed.pcap \
  --baseline /tmp/newa-scenario-smoke/mixed.baseline.json

./build/Release/notevilwifianymore benchmark \
  -b tests/fixtures/office-baseline.json \
  -r tests/fixtures/benign-office.pcap \
  --interface office-main \
  --max-alerts 0

./build/Release/notevilwifianymore regression \
  -s tests/fixtures/validation-suite.json

# Dashboard and local integration smoke checks. alerts.json is a
# pretty-printed golden array, so use the .jsonl fixture as --jsonl input.
./build/Release/notevilwifianymore dashboard \
  --jsonl tests/fixtures/attack-regression-alerts.jsonl \
  --output "${RUNNER_TEMP:-/tmp}/newa-dashboard.html"
grep -q 'newa-data' "${RUNNER_TEMP:-/tmp}/newa-dashboard.html"

./build/Release/notevilwifianymore export \
  --jsonl tests/fixtures/attack-regression-alerts.jsonl \
  --format cef --output "${RUNNER_TEMP:-/tmp}/newa-alerts.cef"
grep -q '^CEF:0|' "${RUNNER_TEMP:-/tmp}/newa-alerts.cef"

./build/Release/notevilwifianymore forward \
  --jsonl tests/fixtures/attack-regression-alerts.jsonl \
  --target file --output "${RUNNER_TEMP:-/tmp}/newa-forwarded.jsonl"
grep -q '"schema_version":"1.0"' "${RUNNER_TEMP:-/tmp}/newa-forwarded.jsonl"
```

These are the same local-only checks run by `dashboard-smoke` and `integration-smoke` in CI and in the release workflow. They open no radio, no listening socket, and no external network connection; syslog forwarding, when used, is AF_UNIX only.

## Recovery

If a release workflow fails after the tag is pushed:

1. Read the failed step in the Actions log.
2. Fix the issue on `main`.
3. For a version-mismatch failure, move the tag only if no release has been published and coordinate with maintainers; otherwise create a new patch version.
4. Re-run the workflow manually with `workflow_dispatch`, selecting the tag, or push a corrected tag.

Never edit published release assets without replacing `SHA256SUMS.txt`, updating the pinned AUR source checksum when the source archive changes, and documenting the change. Prefer a new patch release for published artefacts.
