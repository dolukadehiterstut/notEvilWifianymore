#!/usr/bin/env python3
"""Packaging, reproducibility, and release-checksum regression tests.

CTest registers this file as one test. It is deliberately self-contained so it
can also be run directly during packaging work::

    python3 tests/test_packaging.py

The release-artifact tests build a tiny temporary git repository; no live
capture, radio state, or committed fixture is involved.
"""

from __future__ import annotations

import importlib.util
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Sequence

REPO_ROOT = Path(
    os.environ.get("NEWA_REPO_ROOT", Path(__file__).resolve().parents[1])
).resolve()
RELEASE_SCRIPT = Path(
    os.environ.get("NEWA_RELEASE_SCRIPT", REPO_ROOT / "tools" / "release_artifacts.py")
).resolve()


def load_release_module() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("newa_release_artifacts", RELEASE_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load release script: {RELEASE_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


release = load_release_module()


def run_git(repo: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *arguments],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


@contextmanager
def temporary_repo() -> Iterator[tuple[Path, str]]:
    with tempfile.TemporaryDirectory(prefix="newa-packaging-test-") as temporary:
        repo = Path(temporary) / "source"
        repo.mkdir()
        run_git(repo, "init", "--quiet")
        run_git(repo, "config", "user.name", "Packaging Test")
        run_git(repo, "config", "user.email", "packaging@example.invalid")

        (repo / "src").mkdir()
        (repo / "src" / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
        (repo / "README.md").write_text("packaging fixture\n", encoding="utf-8")
        for name in ("CHANGELOG.md", "LICENSE", "SECURITY.md"):
            (repo / name).write_text(f"{name} fixture\n", encoding="utf-8")
        (repo / "config").mkdir()
        (repo / "config" / "rules.example.yaml").write_text("rules: {}\n", encoding="utf-8")
        (repo / "CMakeLists.txt").write_text(
            "cmake_minimum_required(VERSION 3.16)\nproject(fixture VERSION 1.2.3)\n",
            encoding="utf-8",
        )
        (repo / "RELEASE_DATE_EPOCH").write_text("1700000000\n", encoding="ascii")
        aur = repo / "packaging" / "arch"
        aur.mkdir(parents=True)
        (aur / "PKGBUILD").write_text("pkgname=fixture\npkgver=1.2.3\n", encoding="utf-8")
        (aur / ".SRCINFO").write_text("pkgbase = fixture\n\tpkgver = 1.2.3\n", encoding="utf-8")

        run_git(repo, "add", "--all")
        run_git(repo, "commit", "--quiet", "-m", "fixture")
        commit = run_git(repo, "rev-parse", "HEAD").stdout.strip()
        yield repo, commit


def run_tool(
    *arguments: object,
    overrides: dict[str, str] | None = None,
    remove: Sequence[str] = (),
) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    for key in remove:
        environment.pop(key, None)
    if overrides:
        environment.update(overrides)
    return subprocess.run(
        [sys.executable, str(RELEASE_SCRIPT), *(str(argument) for argument in arguments)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=environment,
    )


def archive_members(path: Path) -> list[tarfile.TarInfo]:
    with tarfile.open(path, mode="r:gz") as archive:
        return archive.getmembers()


def build_source(
    repo: Path, commit: str, output: Path, epoch: int = 1700000000
) -> subprocess.CompletedProcess[str]:
    return run_tool(
        "build",
        "--version",
        "1.2.3",
        "--repo-root",
        repo,
        "--commit",
        commit,
        "--source-date-epoch",
        epoch,
        "--output-dir",
        output,
    )


def srcinfo_values(text: str, key: str) -> list[str]:
    prefix = f"{key} = "
    return [
        line.strip()[len(prefix) :]
        for line in text.splitlines()
        if line.strip().startswith(prefix)
    ]


def pkgbuild_scalar(text: str, key: str) -> str:
    match = re.search(rf"^{re.escape(key)}=(.+)$", text, re.MULTILINE)
    if match is None:
        raise AssertionError(f"PKGBUILD is missing {key}")
    return shlex.split(match.group(1))[0]


def pkgbuild_array(text: str, key: str) -> list[str]:
    match = re.search(rf"^{re.escape(key)}=\((.*?)\)$", text, re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError(f"PKGBUILD is missing {key} array")
    return shlex.split(match.group(1))


def expand_pkgbuild(text: str, values: dict[str, str]) -> str:
    for key, value in values.items():
        text = text.replace(f"${{{key}}}", value)
    return text


class PackagingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("git") is None:
            raise unittest.SkipTest("git is required for release-artifact tests")
        if not RELEASE_SCRIPT.is_file():
            raise AssertionError(f"release script does not exist: {RELEASE_SCRIPT}")

    def test_source_archive_is_reproducible_and_excludes_aur_metadata(self) -> None:
        with temporary_repo() as (repo, commit), tempfile.TemporaryDirectory(
            prefix="newa-packaging-out-"
        ) as temporary:
            first = Path(temporary) / "first"
            second = Path(temporary) / "second"
            for output in (first, second):
                result = build_source(repo, commit, output)
                self.assertEqual(result.returncode, 0, result.stderr)

            name = "notevilwifianymore-1.2.3-source.tar.gz"
            source_one = first / name
            source_two = second / name
            self.assertEqual(source_one.read_bytes(), source_two.read_bytes())

            header = source_one.read_bytes()[:10]
            self.assertEqual(header[3] & 0x1C, 0, "gzip header must not carry a filename")
            self.assertEqual(header[4:8], b"\x00\x00\x00\x00")

            members = archive_members(source_one)
            names = [member.name for member in members]
            self.assertEqual(names, sorted(names))
            self.assertTrue(names)
            prefix = "notevilwifianymore-1.2.3/"
            self.assertTrue(
                all(
                    item in (prefix, prefix.rstrip("/")) or item.startswith(prefix)
                    for item in names
                ),
                f"unexpected archive member: {names[0]}",
            )
            self.assertIn(prefix.rstrip("/"), names)
            self.assertIn(f"{prefix}README.md", names)
            self.assertIn(f"{prefix}RELEASE_DATE_EPOCH", names)
            self.assertIn(f"{prefix}src/main.cpp", names)
            self.assertFalse(
                any("packaging/arch/" in item for item in names),
                "AUR metadata must not be part of the source tarball",
            )
            for member in members:
                self.assertEqual(member.mtime, 1700000000)
                self.assertEqual(member.uid, 0)
                self.assertEqual(member.gid, 0)
                self.assertEqual(member.uname, "")
                self.assertEqual(member.gname, "")

    def test_binary_archive_is_reproducible_and_has_fixed_layout(self) -> None:
        with temporary_repo() as (repo, commit), tempfile.TemporaryDirectory(
            prefix="newa-packaging-bin-"
        ) as temporary:
            root = Path(temporary)
            binary = root / "input-binary"
            binary.write_bytes(b"passive binary fixture\n" * 32)
            binary.chmod(0o755)

            outputs = []
            for label in ("first", "second"):
                output = root / label
                result = run_tool(
                    "build",
                    "--version",
                    "1.2.3",
                    "--repo-root",
                    repo,
                    "--commit",
                    commit,
                    "--binary",
                    binary,
                    "--source-date-epoch",
                    1700000000,
                    "--output-dir",
                    output,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                outputs.append(output)

            name = "notevilwifianymore-1.2.3-linux-x86_64.tar.gz"
            self.assertEqual(
                (outputs[0] / name).read_bytes(), (outputs[1] / name).read_bytes()
            )

            members = archive_members(outputs[0] / name)
            names = [member.name for member in members]
            self.assertEqual(names, sorted(names))
            prefix = "notevilwifianymore-1.2.3/"
            for expected in (
                f"{prefix}notevilwifianymore",
                f"{prefix}README.md",
                f"{prefix}CHANGELOG.md",
                f"{prefix}LICENSE",
                f"{prefix}SECURITY.md",
                f"{prefix}config/rules.example.yaml",
            ):
                self.assertIn(expected, names)
            for member in members:
                self.assertEqual(member.mtime, 1700000000)
                self.assertEqual(member.uid, 0)
                self.assertEqual(member.gid, 0)
                self.assertEqual(member.uname, "")
                self.assertEqual(member.gname, "")
            binary_member = next(
                member for member in members if member.name == f"{prefix}notevilwifianymore"
            )
            self.assertEqual(binary_member.mode & 0o777, 0o755)

    def test_checksums_are_sorted_and_detect_tampering(self) -> None:
        with temporary_repo() as (repo, commit), tempfile.TemporaryDirectory(
            prefix="newa-packaging-checks-"
        ) as temporary:
            root = Path(temporary)
            binary = root / "input-binary"
            binary.write_bytes(b"binary\n")
            output = root / "out"
            result = run_tool(
                "build",
                "--version",
                "1.2.3",
                "--repo-root",
                repo,
                "--commit",
                commit,
                "--binary",
                binary,
                "--source-date-epoch",
                1700000000,
                "--output-dir",
                output,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

            checksums = output / "SHA256SUMS.txt"
            lines = checksums.read_text(encoding="ascii").splitlines()
            self.assertEqual(len(lines), 2)
            for line in lines:
                self.assertRegex(line, r"^[0-9a-f]{64}  \S+$")
            listed = [line.split("  ", 1)[1] for line in lines]
            self.assertEqual(listed, sorted(listed))
            self.assertNotIn("SHA256SUMS.txt", listed)

            result = run_tool(
                "verify", "--checksums", checksums, "--directory", output
            )
            self.assertEqual(result.returncode, 0, result.stderr)

            tampered = output / listed[0]
            with tampered.open("ab") as stream:
                stream.write(b"tamper")
            result = run_tool(
                "verify", "--checksums", checksums, "--directory", output
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("checksum verification failed", result.stderr)

    def test_checksum_parser_rejects_unsafe_and_malformed_entries(self) -> None:
        cases = {
            "invalid-digest": "not-a-digest  file.tar.gz\n",
            "parent-path": f"{'0' * 64}  ../escape.tar.gz\n",
            "absolute-path": f"{'0' * 64}  /etc/passwd\n",
            "windows-separator": f"{'0' * 64}  sub\\file.tar.gz\n",
            "control-character": f"{'0' * 64}  bad\nname.tar.gz\n",
            "duplicate": f"{'0' * 64}  file.tar.gz\n{'1' * 64}  file.tar.gz\n",
            "empty": "",
        }
        with tempfile.TemporaryDirectory(prefix="newa-packaging-parse-") as temporary:
            path = Path(temporary) / "SHA256SUMS.txt"
            for label, contents in cases.items():
                with self.subTest(case=label):
                    path.write_text(contents, encoding="ascii")
                    with self.assertRaises(release.ReleaseError):
                        release.parse_checksums(path)

    def test_verify_expect_rejects_missing_and_unexpected_files(self) -> None:
        with temporary_repo() as (repo, commit), tempfile.TemporaryDirectory(
            prefix="newa-packaging-expect-"
        ) as temporary:
            output = Path(temporary) / "out"
            self.assertEqual(build_source(repo, commit, output).returncode, 0)
            checksums = output / "SHA256SUMS.txt"
            source_name = "notevilwifianymore-1.2.3-source.tar.gz"
            binary_name = "notevilwifianymore-1.2.3-linux-x86_64.tar.gz"

            result = run_tool(
                "verify",
                "--checksums",
                checksums,
                "--directory",
                output,
                "--expect",
                source_name,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

            result = run_tool(
                "verify",
                "--checksums",
                checksums,
                "--directory",
                output,
                "--expect",
                binary_name,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing entries", result.stderr)

            checksums.write_text(
                checksums.read_text(encoding="ascii") + f"{'0' * 64}  extra.txt\n",
                encoding="ascii",
            )
            result = run_tool(
                "verify",
                "--checksums",
                checksums,
                "--directory",
                output,
                "--expect",
                source_name,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unexpected entries", result.stderr)

    def test_source_date_epoch_precedence_is_explicit_env_then_commit(self) -> None:
        with temporary_repo() as (repo, commit), tempfile.TemporaryDirectory(
            prefix="newa-packaging-epoch-"
        ) as temporary:
            name = "notevilwifianymore-1.2.3-source.tar.gz"
            source = Path(temporary) / name

            explicit = Path(temporary) / "explicit"
            result = build_source(repo, commit, explicit, 222)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(archive_members(explicit / name)[0].mtime, 222)
            source.write_bytes((explicit / name).read_bytes())

            env_only = Path(temporary) / "env"
            result = run_tool(
                "build",
                "--version",
                "1.2.3",
                "--repo-root",
                repo,
                "--commit",
                commit,
                "--output-dir",
                env_only,
                overrides={"SOURCE_DATE_EPOCH": "111"},
                remove=("SOURCE_DATE_EPOCH",),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(archive_members(env_only / name)[0].mtime, 111)

            commit_only = Path(temporary) / "commit"
            result = run_tool(
                "build",
                "--version",
                "1.2.3",
                "--repo-root",
                repo,
                "--commit",
                commit,
                "--output-dir",
                commit_only,
                remove=("SOURCE_DATE_EPOCH",),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            commit_time = int(run_git(repo, "log", "-1", "--format=%ct").stdout.strip())
            self.assertEqual(archive_members(commit_only / name)[0].mtime, commit_time)
            source.write_bytes((commit_only / name).read_bytes())

    def test_build_rejects_invalid_inputs(self) -> None:
        with temporary_repo() as (repo, commit), tempfile.TemporaryDirectory(
            prefix="newa-packaging-invalid-"
        ) as temporary:
            output = Path(temporary) / "out"
            bad_version = run_tool(
                "build",
                "--version",
                "1.2",
                "--repo-root",
                repo,
                "--commit",
                commit,
                "--output-dir",
                output,
            )
            self.assertNotEqual(bad_version.returncode, 0)
            self.assertIn("invalid release version", bad_version.stderr)

            bad_epoch = run_tool(
                "build",
                "--version",
                "1.2.3",
                "--repo-root",
                repo,
                "--commit",
                commit,
                "--source-date-epoch",
                -1,
                "--output-dir",
                output,
            )
            self.assertNotEqual(bad_epoch.returncode, 0)
            self.assertIn("SOURCE_DATE_EPOCH", bad_epoch.stderr)

            not_a_repo = Path(temporary) / "empty"
            not_a_repo.mkdir()
            bad_repo = run_tool(
                "build",
                "--version",
                "1.2.3",
                "--repo-root",
                not_a_repo,
                "--output-dir",
                output,
            )
            self.assertNotEqual(bad_repo.returncode, 0)
            self.assertIn("not a git repository", bad_repo.stderr)

    def test_release_epoch_file_is_a_valid_timestamp(self) -> None:
        path = REPO_ROOT / "RELEASE_DATE_EPOCH"
        self.assertTrue(path.is_file(), f"missing {path}")
        value = path.read_text(encoding="ascii").strip()
        self.assertRegex(value, r"^[0-9]+$")
        release.validate_epoch(int(value, 10))

    def test_aur_metadata_matches_project_version_and_checksum(self) -> None:
        pkgbuild_path = REPO_ROOT / "packaging" / "arch" / "PKGBUILD"
        srcinfo_path = REPO_ROOT / "packaging" / "arch" / ".SRCINFO"
        cmake_path = REPO_ROOT / "CMakeLists.txt"
        self.assertTrue(pkgbuild_path.is_file(), f"missing {pkgbuild_path}")
        self.assertTrue(srcinfo_path.is_file(), f"missing {srcinfo_path}")

        pkgbuild = pkgbuild_path.read_text(encoding="utf-8")
        srcinfo = srcinfo_path.read_text(encoding="utf-8")
        cmake = cmake_path.read_text(encoding="utf-8")
        version_match = re.search(
            r"^\s*VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)\b", cmake, re.MULTILINE
        )
        self.assertIsNotNone(version_match, "CMakeLists.txt has no MAJOR.MINOR.PATCH VERSION")
        version = version_match.group(1)

        pkgname = pkgbuild_scalar(pkgbuild, "pkgname")
        pkgver = pkgbuild_scalar(pkgbuild, "pkgver")
        url = pkgbuild_scalar(pkgbuild, "url")
        expanded = expand_pkgbuild(
            pkgbuild,
            {"pkgname": pkgname, "pkgver": pkgver, "url": url},
        )
        sources = pkgbuild_array(expanded, "source")
        checksums = pkgbuild_array(pkgbuild, "sha256sums")
        self.assertEqual(len(sources), 2)
        self.assertEqual(len(checksums), 2)
        self.assertEqual(checksums[1], "SKIP")
        self.assertRegex(checksums[0], r"^[0-9a-f]{64}$")
        self.assertIn(f"{version}-source.tar.gz::", sources[0])
        self.assertIn("releases/download/v", sources[0])
        self.assertIn("SHA256SUMS.txt::", sources[1])
        self.assertIn("sha256sum", pkgbuild)

        self.assertEqual(pkgname, "notevilwifianymore")
        self.assertEqual(pkgver, version)
        self.assertTrue(pkgbuild_scalar(pkgbuild, "pkgrel").isdigit())

        self.assertEqual(srcinfo_values(srcinfo, "pkgbase"), ["notevilwifianymore"])
        self.assertEqual(srcinfo_values(srcinfo, "pkgver"), [version])
        self.assertEqual(srcinfo_values(srcinfo, "sha256sums"), checksums)
        srcinfo_sources = srcinfo_values(srcinfo, "source")
        self.assertEqual(len(srcinfo_sources), 2)
        self.assertEqual(sources, srcinfo_sources)
        self.assertEqual(srcinfo_values(srcinfo, "pkgname"), ["notevilwifianymore"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
