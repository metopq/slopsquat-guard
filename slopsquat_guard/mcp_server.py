"""Zero-dependency stdio MCP server exposing slopsquat-guard."""
from __future__ import annotations
import json
import sys
from typing import Any
from slopsquat_guard.core import scan_path


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    rid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "serverInfo": {"name": "slopsquat-guard", "version": "1.0.0"}, "capabilities": {"tools": {}}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": [
            {"name": "scan_manifests", "description": "Scan PyPI, npm, and Cargo manifests for AI slopsquatting, typosquatting, and dependency confusion."},
        ]}}
    if method == "tools/call":
        args = req.get("params", {}).get("arguments", {})
        rep = scan_path(args.get("path", "."), private_scopes=args.get("private_scopes", []))
        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(rep)}]}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown method: {method}"}}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        sys.stdout.write(json.dumps(handle_request(json.loads(line))) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
