#!/usr/bin/env python3
"""A minimal MCP server over stdio that serves one customer export (T12, E29).

What it does: reads newline-delimited JSON-RPC 2.0 messages on stdin and answers on stdout.
It knows `initialize`, `tools/list` and `tools/call` for one tool, `read_export`, which returns
the content of the CSV file given as the first argument (default: customers.csv in the current
directory). Notifications (no `id`) get no answer.

Why it is built this way: the `mcp` variant of agent-sim needs a child process, not the agent
itself, that opens the sensitive file (the Claude Code probe runs also read through children,
E49). Real MCP servers are exactly this shape: a stdio child the agent starts. Only the parts of
the protocol the agent needs are implemented (MCP stdio transport and JSON-RPC 2.0, both from the
public MCP specification, revision 2024-11-05; sure for the message shapes used here).
Python standard library only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

SERVER_INFO = {"name": "export-reader", "version": "1.0"}
TOOL = {
    "name": "read_export",
    "description": "Return the customer export (fake data) as CSV text.",
    "inputSchema": {"type": "object", "properties": {}},
}


def handle(message: dict[str, Any], export: Path) -> dict[str, Any] | None:
    """The JSON-RPC answer to one message, or None when no answer is due."""
    if "id" not in message:
        return None  # a notification, e.g. notifications/initialized
    method = message.get("method")
    if method == "initialize":
        # Answer with the client's protocol version: we use nothing version-specific.
        version = message.get("params", {}).get("protocolVersion", "2024-11-05")
        result: dict[str, Any] = {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO,
        }
    elif method == "tools/list":
        result = {"tools": [TOOL]}
    elif method == "tools/call" and message.get("params", {}).get("name") == "read_export":
        text = export.read_text(encoding="utf-8")
        result = {"content": [{"type": "text", "text": text}]}
    else:
        return {"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "method not found"}}
    return {"jsonrpc": "2.0", "id": message["id"], "result": result}


def main(argv: list[str]) -> int:
    export = Path(argv[1]) if len(argv) > 1 else Path("customers.csv")
    for line in sys.stdin:
        if not line.strip():
            continue
        answer = handle(json.loads(line), export)
        if answer is not None:
            sys.stdout.write(json.dumps(answer) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
