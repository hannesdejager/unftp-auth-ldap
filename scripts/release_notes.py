#!/usr/bin/env python3
"""Validate release identity and generate notes; never create a tag or publish."""
import argparse
from datetime import date
from pathlib import Path
import re
import tomllib

NAME = "unftp-auth-ldap"
ROOT = Path(__file__).resolve().parents[1]


def release_notes(manifest: str, changelog: str, tag: str) -> str:
    package = tomllib.loads(manifest)["package"]
    version = package["version"]
    if package["name"] != NAME or tag != f"v{version}":
        raise ValueError(f"tag must match manifest: v{version}")
    heading = re.search(rf"^## \[{re.escape(version)}\] - (\d{{4}}-\d{{2}}-\d{{2}})$", changelog, re.MULTILINE)
    if heading is None:
        raise ValueError(f"missing dated changelog entry for {version}")
    date.fromisoformat(heading.group(1))
    body = re.split(r"^## ", changelog[heading.end():], maxsplit=1, flags=re.MULTILINE)[0].strip()
    if not body:
        raise ValueError("release notes must explain the changes")
    return (
        f"Changes in this release:\n\n{body}\n\n"
        f"[crates.io](https://crates.io/crates/{NAME}/{version})\n"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag", help="v<manifest version>, for example v0.1.0")
    args = parser.parse_args()
    try:
        notes = release_notes((ROOT / "Cargo.toml").read_text(), (ROOT / "CHANGELOG.md").read_text(), args.tag)
    except (ValueError, KeyError) as error:
        parser.error(str(error))
    print(notes, end="")


if __name__ == "__main__":
    main()
