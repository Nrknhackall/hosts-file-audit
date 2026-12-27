"""Validate local hosts-file address and hostname mappings without DNS queries."""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def audit(text: str) -> list[str]:
    findings: list[str] = []
    seen: dict[str, int] = {}
    for line_no, raw in enumerate(text.splitlines(), start=1):
        content = raw.split("#", 1)[0].strip()
        if not content:
            continue
        fields = content.split()
        if len(fields) < 2:
            findings.append(f"line {line_no}: expected an IP address followed by at least one hostname")
            continue
        try:
            ipaddress.ip_address(fields[0])
        except ValueError:
            findings.append(f"line {line_no}: invalid IP address: {fields[0]}")
            continue
        for hostname in fields[1:]:
            # A single terminal dot is the conventional absolute-name form.
            # Removing every terminal dot would silently accept empty labels.
            name = hostname[:-1] if hostname.endswith(".") else hostname
            labels = name.split(".")
            if not name or len(name) > 253 or any(not HOST_LABEL.fullmatch(label) for label in labels):
                findings.append(f"line {line_no}: invalid hostname: {hostname}")
                continue
            normalized = name.casefold()
            if normalized in seen:
                findings.append(f"line {line_no}: duplicate hostname '{hostname}' (first seen on line {seen[normalized]})")
            else:
                seen[normalized] = line_no
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check a hosts file locally; no name resolution or edits are performed.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        text = args.file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        print(f"ERROR: cannot read hosts file: {exc}", file=sys.stderr)
        return 2
    findings = audit(text)
    if args.json:
        print(json.dumps({"file": str(args.file), "findings": findings, "valid": not findings}, ensure_ascii=False, indent=2))
    elif findings:
        for finding in findings:
            print(f"ERROR: {finding}")
    else:
        print("OK: hosts mappings are syntactically valid")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
