#!/usr/bin/env python3
"""Fail unless CHANGELOG.md is current for the release tag being built.

The release workflow runs this before the build matrix. The first non-
Unreleased Keep-a-Changelog entry must be the release version, and that entry
must link to the GitHub release for the exact tag.
"""

import argparse
import datetime
import re
import sys
from pathlib import Path

HEADING_RE = re.compile(r"^## \[([^\]]+)\](?: - (\d{4}-\d{2}-\d{2}))?[ \t]*$")
TAG_RE = re.compile(r"^of-v[A-Za-z0-9][A-Za-z0-9._-]*$")


def fail(message):
    sys.exit(f"changelog check failed: {message}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag", required=True, help="release tag, for example of-v0.1.22")
    parser.add_argument("--file", default="CHANGELOG.md", help="changelog path")
    args = parser.parse_args()

    tag = args.tag
    if not TAG_RE.fullmatch(tag):
        fail(f"invalid release tag: {tag!r}")
    version = tag[len("of-v") :]
    path = Path(args.file)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        fail(f"cannot read {path}: {exc}")
    except UnicodeDecodeError as exc:
        fail(f"{path} is not valid UTF-8: {exc}")

    first_release = None
    for line in text.splitlines():
        match = HEADING_RE.match(line)
        if not match:
            continue
        heading_version, heading_date = match.groups()
        if heading_version.lower() == "unreleased":
            continue
        first_release = (heading_version, heading_date)
        break

    if first_release is None:
        fail(f"{path} has no release heading")
    heading_version, heading_date = first_release
    if heading_version != version:
        fail(
            f"newest changelog release is {heading_version!r}, "
            f"but the release tag is {tag!r} ({version!r})"
        )
    if heading_date is None:
        fail(f"release heading for {version!r} has no ISO date")
    try:
        datetime.date.fromisoformat(heading_date)
    except ValueError:
        fail(f"release heading for {version!r} has invalid date {heading_date!r}")

    link_re = re.compile(
        r"^\["
        + re.escape(version)
        + r"\]:[ \t]+https://github\.com/[^\s/]+/[^\s/]+/releases/tag/"
        + re.escape(tag)
        + r"[ \t]*$",
        re.MULTILINE,
    )
    if not link_re.search(text):
        fail(f"changelog entry {version!r} has no link reference to the GitHub release for {tag!r}")

    print(f"changelog check ok - {tag} is the newest release entry")


if __name__ == "__main__":
    main()
