# Releasing and CI

Phase 3A adds continuous integration and tag-driven release automation around the passive WIDS. Phase 3B adds offline scenario generation and a generation/replay smoke check. Phase 3C adds offline validation benchmarks and regression suites with their own smoke check. None of these phases changes runtime behavior or the project's receive-only boundary.

## CI workflow

`.github/workflows/ci.yml` runs on pushes to `main`, pull requests, and manual dispatch. It contains:

| Job | Purpose |
|---|---|
| `build-test` | GCC/Clang × Debug/Release matrix using CMake presets and the full `ctest` suite |
| `seccomp-smoke` | `--version`, `monitor --dry-run`, `baseline-diff`, offline `replay`, and `query` with `--sandbox` enabled |
| `scenario-smoke` | Offline `scenario --list`, `scenario --name mixed`, and replay of the generated mixed capture |
| `validation-smoke` | Offline benign benchmark, multi-adapter benchmark, and golden `regression --suite` check |
| `sanitizers` | ASan, UBSan, and TSan builds and tests |
| `coverage` | GCov/LCOV data collection, filtered report, and workflow artifact upload |

All builds use the project's strict warning flags. Secrets are not required by CI. The in-child seccomp enforcement test is skipped only under sanitizers because sanitizer runtimes make syscalls outside the fixed allowlist; the normal matrix runs it.

## Versioning

- Package version: `project(... VERSION ...)` in `CMakeLists.txt`.
- Human-facing phase history: `CHANGELOG.md`.
- Alert schema: `1.0`; baseline schema: `1.0`; SQLite history schema: `1`; scenario manifest schema: `1`; validation suite manifest schema: `1`.

A release tag must be `v` plus the exact CMake project version, for example `v0.1.0`. The release workflow verifies this before publishing.

## Release procedure

1. Confirm `main` is green in CI.
2. Update `CMakeLists.txt` if the package version changes.
3. Add a `CHANGELOG.md` entry describing added, changed, fixed, and non-goal items.
4. Update the version/phase line and any operator-facing notes in `README.md`.
5. Commit the release-preparation changes to `main`.
6. Create and push an annotated tag only when the release is intended:

   ```bash
   git tag -a v0.1.0 -m "notEvilWifianymore 0.1.0"
   git push origin v0.1.0
   ```

7. `.github/workflows/release.yml` then:
   - checks out the tag,
   - verifies the tag against the CMake version,
   - builds and runs the full test suite,
   - runs a sandboxed offline replay smoke check,
   - runs an offline validation benchmark/regression smoke check,
   - creates a source archive and a Linux x86_64 binary archive,
   - writes `SHA256SUMS.txt`,
   - uploads those assets as a workflow artifact,
   - creates or updates the GitHub release.

The workflow is idempotent for assets: if the release already exists, it uploads the archives with `--clobber` rather than failing.

## Local reproduction

```bash
cmake --preset Release
cmake --build --preset Release --parallel
ctest --test-dir build/Release --output-on-failure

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
```

## Recovery

If a release workflow fails after the tag is pushed:

1. Read the failed step in the Actions log.
2. Fix the issue on `main`.
3. For a version-mismatch failure, move the tag only if no release has been published and coordinate with maintainers; otherwise create a new patch version.
4. Re-run the workflow manually with `workflow_dispatch`, selecting the tag, or push a corrected tag.

Never edit published release assets without replacing `SHA256SUMS.txt` and documenting the change.
