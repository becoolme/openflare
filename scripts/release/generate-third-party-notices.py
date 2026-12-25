#!/usr/bin/env python3
"""Generate THIRD_PARTY_NOTICES for release binaries, packs and images.

Usage:
    generate-third-party-notices.py [--output FILE] [--check] [--cargo-about PATH]

The generated file aggregates:
  - cargo-about output for the root Rust workspace;
  - cargo-about output for of-bundler (its own workspace, embedded in `of`
    release binaries and installed next to `of` in the standalone image);
  - vendored third_party/* LICENSE/NOTICE files and the license texts under
    third_party/kitesurf/licenses/;
  - the vendored node polyfill package licenses under of-bundler/vendor/pkgs/;
  - the OFL font licenses shipped in facade/kitesurf-public/fonts/.

--check regenerates into memory and fails when the destination file differs.
The default --cargo-about is `cargo about`; tests may point it at a stub.
"""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "about.toml"
TEMPLATE = ROOT / "about.hbs"

WORKSPACES = [
    ("Root Rust workspace", ROOT / "Cargo.toml"),
    ("of-bundler Rust workspace", ROOT / "of-bundler" / "Cargo.toml"),
]


def is_license_file(name: str) -> bool:
    return name in {"LICENSE", "NOTICE"} or name.startswith(
        ("LICENSE-", "LICENSE.", "NOTICE-", "NOTICE.")
    )


def static_notice_files() -> list[Path]:
    files: set[Path] = set()

    third_party = ROOT / "third_party"
    for path in third_party.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if is_license_file(path.name) or "/licenses/" in rel:
            files.add(path)

    vendor = ROOT / "of-bundler" / "vendor" / "pkgs"
    for path in vendor.rglob("*"):
        if path.is_file() and is_license_file(path.name):
            files.add(path)

    fonts = ROOT / "facade" / "kitesurf-public" / "fonts"
    for path in fonts.glob("*OFL*.txt"):
        if path.is_file():
            files.add(path)

    return sorted(files, key=lambda p: p.relative_to(ROOT).as_posix())


def cargo_about_prefix(override: str | None) -> list[str]:
    if override:
        parts = shlex.split(override)
        if not parts:
            sys.exit("--cargo-about must not be empty")
        return parts
    env_override = os.environ.get("OF_CARGO_ABOUT")
    if env_override:
        parts = shlex.split(env_override)
        if parts:
            return parts
    cargo = os.environ.get("CARGO", "cargo")
    return [cargo, "about"]


def render_rust_notices(
    prefix: list[str], manifest: Path, destination: Path
) -> str:
    cmd = [
        *prefix,
        "generate",
        "--config",
        str(CONFIG),
        "--manifest-path",
        str(manifest),
        "--workspace",
        "--all-features",
        "--locked",
        str(TEMPLATE),
        "-o",
        str(destination),
    ]
    try:
        subprocess.run(cmd, cwd=ROOT, check=True)
    except FileNotFoundError as exc:
        sys.exit(f"cargo-about is required to generate third-party notices: {exc}")
    except subprocess.CalledProcessError as exc:
        sys.exit(f"cargo-about failed for {manifest.relative_to(ROOT)} (exit {exc.returncode})")
    text = destination.read_text(encoding="utf-8")
    if not text.strip():
        sys.exit(f"cargo-about produced an empty notice for {manifest.relative_to(ROOT)}")
    return text.rstrip() + "\n"


def generate(prefix: list[str]) -> bytes:
    if not CONFIG.is_file():
        sys.exit(f"missing cargo-about config: {CONFIG}")
    if not TEMPLATE.is_file():
        sys.exit(f"missing cargo-about template: {TEMPLATE}")

    sections: list[str] = []
    sections.append(
        """THIRD_PARTY_NOTICES
===================

This file lists the third-party software and license texts redistributed with
OpenFlare release binaries, runtime packs and container images. It is generated
at release time by scripts/release/generate-third-party-notices.py.
"""
    )

    with tempfile.TemporaryDirectory(prefix="of-third-party-notices-") as tmp:
        tmpdir = Path(tmp)
        for index, (label, manifest) in enumerate(WORKSPACES):
            rendered = render_rust_notices(prefix, manifest, tmpdir / f"rust-{index}.txt")
            sections.append(f"{'=' * 80}\n{label}\n{'=' * 80}\n\n{rendered}")

    static_files = static_notice_files()
    if not static_files:
        sys.exit("no static third-party license or notice files found")
    sections.append(
        f"{'=' * 80}\nVendored third-party components\n{'=' * 80}\n"
    )
    for path in static_files:
        rel = path.relative_to(ROOT).as_posix()
        try:
            body = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            sys.exit(f"third-party notice {rel} is not UTF-8 text: {exc}")
        if not body.strip():
            sys.exit(f"third-party notice {rel} is empty")
        sections.append(
            f"{'-' * 80}\n{rel}\n{'-' * 80}\n\n{body.rstrip()}\n"
        )

    return ("\n".join(sections).rstrip() + "\n").encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        default=str(ROOT / "THIRD_PARTY_NOTICES"),
        help="output path (default: repository root THIRD_PARTY_NOTICES)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail when the output file does not match the generated bytes",
    )
    parser.add_argument(
        "--cargo-about",
        default=None,
        help="cargo-about executable or command prefix (default: `cargo about`)",
    )
    args = parser.parse_args()

    output = Path(args.output)
    data = generate(cargo_about_prefix(args.cargo_about))

    if args.check:
        if not output.is_file():
            sys.exit(f"missing third-party notices file: {output}")
        if output.read_bytes() != data:
            sys.exit(
                f"{output} is out of date; rerun scripts/release/generate-third-party-notices.py"
            )
        print(f"third-party notices check ok: {output}")
        return 0

    if output.exists():
        if output.is_dir():
            sys.exit(f"output path is a directory: {output}")
        if output.is_symlink():
            sys.exit(f"refusing to replace symlink output: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    tmp = output.with_name(f".{output.name}.tmp-{os.getpid()}")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, output)
    finally:
        if tmp.exists():
            tmp.unlink()
    print(f"wrote third-party notices: {output} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
