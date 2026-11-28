# Arch Linux packaging

This directory contains AUR-ready metadata for `notEvilWifianymore`. The package builds from the deterministic **release source tarball**, never from a working tree, live capture, radio state, or generated traffic.

## Files

| File | Purpose |
|---|---|
| `PKGBUILD` | Build recipe for `makepkg`; downloads the tagged source archive and `SHA256SUMS.txt` from the GitHub release |
| `.SRCINFO` | AUR metadata generated from `PKGBUILD`; must be updated alongside it |

The package installs:

- `/usr/bin/notevilwifianymore`
- documentation under `/usr/share/doc/notevilwifianymore/`
- the MIT license under `/usr/share/licenses/notevilwifianymore/`
- the example rules file under `/usr/share/notevilwifianymore/rules.example.yaml`

## Checksum policy

`sha256sums` pins the source archive because `tools/release_artifacts.py` produces it byte-for-byte from a git commit with the tracked `RELEASE_DATE_EPOCH` timestamp. `SHA256SUMS.txt` uses `SKIP`, but `prepare()` still cross-checks that the downloaded checksum file contains the pinned source-archive hash. The binary archive hash in `SHA256SUMS.txt` is intentionally not pinned in the AUR recipe: it depends on the compiler and system libraries used for a given build.

## Installing manually

Copy `PKGBUILD` and `.SRCINFO` into an empty directory, then run:

```bash
makepkg -si
```

After the package is published to the AUR, an AUR helper can install it directly:

```bash
paru -S notevilwifianymore
# or
yay -S notevilwifianymore
```

The `check()` function runs `notevilwifianymore --version`; no radio or capture interface is required.

## Updating for a release

1. Build the release artefacts with `python3 tools/release_artifacts.py build ...` as described in [docs/RELEASING.md](../../docs/RELEASING.md).
2. Copy the new 64-character source archive hash into `sha256sums` in `PKGBUILD`.
3. Update `pkgver` in `PKGBUILD` and regenerate `.SRCINFO` with `makepkg --printsrcinfo > .SRCINFO`.
4. Reset `pkgrel=1` for a new upstream version, or increment it for a packaging-only change.
5. Check syntax and metadata:

   ```bash
   bash -n PKGBUILD
   makepkg --printsrcinfo | diff -u .SRCINFO -
   ```

6. Build locally with `makepkg -si` and confirm the installed binary reports the new version.

The packaging unit suite (`tests/test_packaging.py`) checks that `PKGBUILD` and `.SRCINFO` agree on package name, version, source URLs, and checksum entries.
