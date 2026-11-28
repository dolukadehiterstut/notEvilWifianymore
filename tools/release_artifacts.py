#!/usr/bin/env python3
"""Build and verify deterministic release archives for notEvilWifianymore.

The source archive is created with ``git archive`` over the tracked files that
are not AUR-only metadata. AUR metadata lives in ``packaging/arch/`` and is
deliberately excluded so the source tarball checksum can be committed without
creating a self-reference.

All tar members are normalized (sorted names, fixed mtime, fixed ownership) and
gzip headers carry no filename or timestamp. Re-running ``build`` with the same
commit, version, and SOURCE_DATE_EPOCH produces byte-identical archives.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Iterable, Sequence

PACKAGE = "notevilwifianymore"
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
CHECKSUM_RE = re.compile(r"^([0-9a-f]{64})  ([^\r\n]+)$")
AUR_METADATA_PREFIX = "packaging/arch/"
DOC_FILES = ("README.md", "CHANGELOG.md", "LICENSE", "SECURITY.md")


class ReleaseError(RuntimeError):
    """A user-facing release artefact error."""


def git(repo: Path, *arguments: str) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo), *arguments],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        detail = getattr(error, "stderr", "").strip()
        raise ReleaseError(f"git {' '.join(arguments)} failed: {detail or error}") from error
    return completed.stdout


def validate_version(version: str) -> None:
    if not VERSION_RE.fullmatch(version):
        raise ReleaseError(f"invalid release version {version!r}; expected MAJOR.MINOR.PATCH")


def validate_epoch(epoch: int) -> None:
    if epoch < 0 or epoch > 253402300799:
        raise ReleaseError("SOURCE_DATE_EPOCH must be between 0 and 253402300799")


def resolve_epoch(repo: Path, commit: str, explicit: int | None) -> int:
    value = explicit
    if value is None:
        environment = os.environ.get("SOURCE_DATE_EPOCH")
        if environment is not None:
            try:
                value = int(environment, 10)
            except ValueError as error:
                raise ReleaseError("SOURCE_DATE_EPOCH must be a decimal integer") from error
    if value is None:
        try:
            value = int(git(repo, "log", "-1", "--format=%ct", commit).strip(), 10)
        except ValueError as error:
            raise ReleaseError(f"cannot determine timestamp for commit {commit!r}") from error
    validate_epoch(value)
    return value


def source_files(repo: Path, commit: str) -> list[str]:
    try:
        raw = subprocess.run(
            ["git", "-C", str(repo), "ls-tree", "-r", "-z", "--name-only", commit],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise ReleaseError(f"cannot list tracked files at {commit!r}: {error}") from error
    names = [name.decode("utf-8") for name in raw.stdout.split(b"\0") if name]
    return sorted(
        name
        for name in names
        if not name.startswith(AUR_METADATA_PREFIX)
        and not name.endswith("/")
    )


def normalize_tar(tar_bytes: bytes, epoch: int) -> bytes:
    """Rewrite a tar stream with deterministic member metadata and ordering."""
    source = io.BytesIO(tar_bytes)
    output = io.BytesIO()
    with tarfile.open(fileobj=source, mode="r:") as input_tar:
        members = sorted(input_tar.getmembers(), key=lambda member: member.name)
        with tarfile.open(fileobj=output, mode="w", format=tarfile.GNU_FORMAT) as output_tar:
            for member in members:
                info = tarfile.TarInfo(member.name)
                info.mode = member.mode & 0o7777
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mtime = epoch
                info.linkname = ""
                payload = None
                if member.isfile():
                    info.type = tarfile.REGTYPE
                    extracted = input_tar.extractfile(member)
                    payload = extracted.read() if extracted is not None else b""
                    info.size = len(payload)
                elif member.issym():
                    info.type = tarfile.SYMTYPE
                    info.linkname = member.linkname
                    info.size = 0
                elif member.isdir():
                    info.type = tarfile.DIRTYPE
                    info.size = 0
                else:
                    raise ReleaseError(f"unsupported archive member type: {member.name}")
                output_tar.addfile(info, io.BytesIO(payload) if payload is not None else None)
    return output.getvalue()


def gzip_deterministic(data: bytes) -> bytes:
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0, compresslevel=9) as stream:
        stream.write(data)
    return output.getvalue()


def write_source_archive(
    repo: Path, commit: str, version: str, epoch: int, destination: Path
) -> None:
    files = source_files(repo, commit)
    if not files:
        raise ReleaseError(f"no tracked source files at {commit!r}")
    prefix = f"{PACKAGE}-{version}/"
    try:
        completed = subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "archive",
                "--format=tar",
                f"--prefix={prefix}",
                commit,
                "--",
                *files,
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        detail = getattr(error, "stderr", b"").decode(errors="replace").strip()
        raise ReleaseError(f"cannot archive {commit!r}: {detail or error}") from error
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(gzip_deterministic(normalize_tar(completed.stdout, epoch)))


def write_binary_archive(
    repo: Path, binary: Path, version: str, epoch: int, destination: Path
) -> None:
    if not binary.is_file():
        raise ReleaseError(f"release binary does not exist: {binary}")
    with tempfile.TemporaryDirectory(prefix="newa-release-") as temporary:
        root = Path(temporary) / f"{PACKAGE}-{version}"
        root.mkdir()
        shutil_copy(binary, root / PACKAGE, 0o755)
        for name in DOC_FILES:
            source = repo / name
            if not source.is_file():
                raise ReleaseError(f"required release file is missing: {source}")
            shutil_copy(source, root / name, 0o644)
        rules_source = repo / "config" / "rules.example.yaml"
        if not rules_source.is_file():
            raise ReleaseError(f"required release file is missing: {rules_source}")
        (root / "config").mkdir()
        shutil_copy(rules_source, root / "config" / "rules.example.yaml", 0o644)

        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w", format=tarfile.GNU_FORMAT) as archive:
            for path in sorted(root.rglob("*")):
                relative = path.relative_to(temporary)
                info = tarfile.TarInfo(relative.as_posix())
                info.mode = 0o755 if path.is_dir() else 0o644
                if path.name == PACKAGE and path.parent == root:
                    info.mode = 0o755
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mtime = epoch
                if path.is_dir():
                    info.type = tarfile.DIRTYPE
                    info.size = 0
                    archive.addfile(info)
                else:
                    payload = path.read_bytes()
                    info.type = tarfile.REGTYPE
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(gzip_deterministic(output.getvalue()))


def shutil_copy(source: Path, destination: Path, mode: int) -> None:
    destination.write_bytes(source.read_bytes())
    destination.chmod(mode)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_checksums(directory: Path, names: Sequence[str]) -> Path:
    lines = []
    for name in sorted(names):
        path = directory / name
        if not path.is_file():
            raise ReleaseError(f"cannot checksum missing file: {path}")
        lines.append(f"{sha256(path)}  {name}\n")
    checksums = directory / "SHA256SUMS.txt"
    checksums.write_text("".join(lines), encoding="ascii")
    return checksums


def parse_checksums(path: Path) -> dict[str, str]:
    try:
        lines = path.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as error:
        raise ReleaseError(f"cannot read checksum file {path}: {error}") from error
    result: dict[str, str] = {}
    for number, line in enumerate(lines, start=1):
        if not line:
            continue
        match = CHECKSUM_RE.fullmatch(line)
        if match is None:
            raise ReleaseError(f"invalid checksum line {number} in {path}")
        digest, name = match.groups()
        if any(ord(character) < 32 or ord(character) == 127 for character in name):
            raise ReleaseError(f"invalid control character in checksum filename at line {number}")
        if name.startswith("/") or ".." in Path(name).parts or "\\" in name:
            raise ReleaseError(f"unsafe checksum filename at line {number}: {name}")
        if name in result:
            raise ReleaseError(f"duplicate checksum entry for {name}")
        result[name] = digest
    if not result:
        raise ReleaseError(f"checksum file is empty: {path}")
    return result


def verify_checksums(checksums_path: Path, directory: Path, expected: Sequence[str]) -> None:
    entries = parse_checksums(checksums_path)
    targets = sorted(set(expected)) if expected else sorted(entries)
    missing = [name for name in targets if name not in entries]
    if missing:
        raise ReleaseError("checksum file is missing entries: " + ", ".join(missing))
    if expected:
        unexpected = [name for name in sorted(entries) if name not in targets]
        if unexpected:
            raise ReleaseError("checksum file has unexpected entries: " + ", ".join(unexpected))
    failures = []
    for name in targets:
        path = directory / name
        if not path.is_file():
            failures.append(f"{name}: missing file")
            continue
        actual = sha256(path)
        if actual != entries[name]:
            failures.append(f"{name}: expected {entries[name]}, got {actual}")
    if failures:
        raise ReleaseError("checksum verification failed:\n  " + "\n  ".join(failures))


def build(arguments: argparse.Namespace) -> int:
    repo = Path(arguments.repo_root).resolve()
    if not (repo / ".git").exists():
        raise ReleaseError(f"not a git repository: {repo}")
    validate_version(arguments.version)
    epoch = resolve_epoch(repo, arguments.commit, arguments.source_date_epoch)
    output = Path(arguments.output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)

    source_name = f"{PACKAGE}-{arguments.version}-source.tar.gz"
    write_source_archive(repo, arguments.commit, arguments.version, epoch, output / source_name)
    names = [source_name]

    if arguments.binary is not None:
        binary_name = f"{PACKAGE}-{arguments.version}-linux-x86_64.tar.gz"
        write_binary_archive(
            repo,
            Path(arguments.binary).resolve(),
            arguments.version,
            epoch,
            output / binary_name,
        )
        names.append(binary_name)

    checksums = write_checksums(output, names)
    print(f"built {source_name}" + (f" and {names[1]}" if len(names) == 2 else ""))
    print(f"wrote {checksums}")
    print(f"SOURCE_DATE_EPOCH={epoch}")
    return 0


def verify(arguments: argparse.Namespace) -> int:
    verify_checksums(
        Path(arguments.checksums).resolve(),
        Path(arguments.directory).resolve(),
        tuple(arguments.expect),
    )
    print("checksum verification passed")
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    subcommands = root.add_subparsers(dest="command", required=True)

    build_command = subcommands.add_parser("build", help="build deterministic release artefacts")
    build_command.add_argument("--version", required=True, help="package version, e.g. 0.1.0")
    build_command.add_argument("--binary", help="optional release binary to include")
    build_command.add_argument("--output-dir", required=True, help="destination directory")
    build_command.add_argument("--repo-root", default=".", help="source repository root")
    build_command.add_argument("--commit", default="HEAD", help="git ref for the source archive")
    build_command.add_argument(
        "--source-date-epoch",
        type=int,
        help="override SOURCE_DATE_EPOCH (otherwise env, then commit timestamp)",
    )
    build_command.set_defaults(handler=build)

    verify_command = subcommands.add_parser("verify", help="verify SHA256SUMS.txt entries")
    verify_command.add_argument("--checksums", required=True, help="path to SHA256SUMS.txt")
    verify_command.add_argument("--directory", default=".", help="directory containing artefacts")
    verify_command.add_argument(
        "--expect",
        action="append",
        default=[],
        help="require and verify only this filename (repeatable)",
    )
    verify_command.set_defaults(handler=verify)
    return root


def main(argv: Iterable[str] | None = None) -> int:
    arguments = parser().parse_args(list(argv) if argv is not None else None)
    try:
        return int(arguments.handler(arguments))
    except ReleaseError as error:
        print(f"release-artifacts: error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
