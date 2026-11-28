## Summary

<!-- Describe the passive defensive change and why it is needed. -->

## Type of change

- [ ] Bug fix
- [ ] New defensive detection or parser capability
- [ ] Configuration/CLI improvement
- [ ] Build, CI, or release automation
- [ ] Documentation or repository policy
- [ ] Refactor with no behavior change

## Passive-only checklist

- [ ] No TX path, injection, replay generation, deauthentication generation, active probing, credential cracking, or payload parsing was added.
- [ ] Client identifiers remain pseudonymized by default; any new stored field is justified.
- [ ] Alert schema compatibility is preserved, or the version change is explained.

## Verification

- [ ] `cmake --preset Release`
- [ ] `cmake --build --preset Release --parallel`
- [ ] `ctest --test-dir build/Release --output-on-failure` passes (94/94, or the expected-count change is explained)
- [ ] New or changed behavior has unit-test coverage
- [ ] Offline validation smoke checks pass if detection, parsing, or validation code changed
- [ ] Golden fixtures were not refreshed unless the behavior change was intentional and reviewed
- [ ] README/docs and `CHANGELOG.md` were updated
- [ ] Workflow YAML was checked with `actionlint` if `.github/workflows/` changed

## Checklist

- [ ] The change is scoped to the problem in the summary.
- [ ] Strict warnings remain clean (`-Wall -Wextra -Wpedantic -Wconversion -Werror`).
- [ ] No secrets, raw captures, or personally identifying sample data were committed.
- [ ] Related issue, if any, is linked below.

Closes #
