"""CLI for slopsquat-guard."""
from __future__ import annotations
import argparse
import json
import sys
from slopsquat_guard.core import scan_path, to_markdown, to_sarif


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="slopsquat-guard", description="Catch AI-hallucinated packages, typosquatting, and dependency confusion.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="Scan a manifest file or repository directory.")
    s.add_argument("path", default=".", nargs="?")
    s.add_argument("--private-scope", action="append", default=[])
    s.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown")
    args = p.parse_args(argv)
    rep = scan_path(args.path, private_scopes=args.private_scope)
    if args.format == "sarif":
        print(to_sarif(rep))
    elif args.format == "json":
        print(json.dumps(rep, indent=2))
    else:
        print(to_markdown(rep))
    return 0 if rep["clean"] else 1


if __name__ == "__main__":
    sys.exit(main())
