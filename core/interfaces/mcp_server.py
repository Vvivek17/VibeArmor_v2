"""Model Context Protocol (MCP) Server for Cursor, Windsurf, and Claude Code."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

try:
    from mcp.server.mcpserver import MCPServer as _MCPServerCls  # mcp >= 2.0
except ImportError:
    from mcp.server.fastmcp import FastMCP as _MCPServerCls  # mcp 1.x

from core.engine import scan_and_heal

mcp = _MCPServerCls("VibeArmor")


@mcp.tool()
def vibearmor_scan(workspace_dir: str) -> str:
    """Run <180ms cross-layer AST/SQL/Secret/Supply-Chain security scan on a workspace directory."""
    report = scan_and_heal(workspace_dir, auto_heal=False)
    return json.dumps(
        {
            "clean_fast_path": report.clean_fast_path,
            "scan_latency_ms": report.scan_latency_ms,
            "summary": report.summary,
            "findings": [f.model_dump() for f in report.findings_before],
        },
        indent=2,
    )


@mcp.tool()
def vibearmor_heal(workspace_dir: str) -> str:
    """Auto-remediate vulnerabilities using Minimal Security Slicing + 3-Gate Verification."""
    report = scan_and_heal(workspace_dir, auto_heal=True)
    return json.dumps(
        {
            "total_latency_ms": report.total_latency_ms,
            "summary": report.summary,
            "patches": [
                {
                    "rule_id": p.rule_id,
                    "status": p.status.value,
                    "strategy_used": p.strategy_used,
                    "files_modified": [e.file_path for e in p.edits],
                    "gates_passed": [g.passed for g in p.gates],
                    "abstention_note": p.abstention_note,
                }
                for p in report.patches
            ],
        },
        indent=2,
    )


@mcp.tool()
def vibearmor_heal_snippet(filename: str, content: str) -> str:
    """Scan and auto-heal an in-memory code/SQL snippet before writing it to the user's repo."""
    with tempfile.TemporaryDirectory(prefix="vibearmor_mcp_") as tmp:
        root = Path(tmp)
        fpath = root / filename
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(content, encoding="utf-8")
        report = scan_and_heal(root, auto_heal=True)
        healed_text = fpath.read_text(encoding="utf-8") if fpath.exists() else content
        return json.dumps(
            {
                "filename": filename,
                "summary": report.summary,
                "healed_content": healed_text,
                "abstentions": [a.abstention_reason for a in report.abstentions],
            },
            indent=2,
        )


def run_mcp_server() -> None:
    mcp.run()
