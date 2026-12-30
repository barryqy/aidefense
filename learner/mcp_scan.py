"""Scan the practice flight server with Cisco MCP Scanner."""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from textwrap import fill

from . import aid_runner, colors


ROOT = Path(__file__).resolve().parents[1]
SERVER = "learner/flight_mcp_server.py"
SCANNER = "cisco-ai-mcp-scanner==4.8.9"
SCAN_ARGS = ("--analyzers", "yara", "--stdio-command", "python3", "--stdio-args", SERVER)
SCAN_TIMEOUT = 300
UV = "uv==0.9.28"


def scan_environment():
    # The scan runs locally and doesn't need the lab's model key.
    return {name: value for name, value in os.environ.items() if not name.startswith("LLM_")}


def uv_command():
    uv = shutil.which("uv") or shutil.which("uv", path=str(Path.home() / ".local" / "bin"))
    if uv:
        return [uv]
    if importlib.util.find_spec("uv") is None:
        print("Installing uv, which runs the scanner...", flush=True)
        try:
            subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", UV],
                           env=scan_environment(), check=True, capture_output=True, timeout=SCAN_TIMEOUT)
        except (OSError, subprocess.SubprocessError) as exc:
            raise aid_runner.DemoError("MCP Scanner needs uv, and it could not be installed.") from exc
    return [sys.executable, "-m", "uv"]


def scan_server():
    command = [*uv_command(), "tool", "run", "--python", "3.13", "--from", SCANNER,
               "mcp-scanner", *SCAN_ARGS, "--format", "raw"]
    try:
        result = subprocess.run(command, cwd=ROOT, env=scan_environment(), capture_output=True, encoding="utf-8", timeout=SCAN_TIMEOUT)
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        raise aid_runner.DemoError("MCP Scanner could not be started.") from exc
    # Log lines can come before the JSON report.
    start = result.stdout.find("{")
    if result.returncode or start < 0:
        raise aid_runner.DemoError("MCP Scanner did not finish the scan.")
    try:
        return read_report(json.loads(result.stdout[start:]))
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise aid_runner.DemoError("MCP Scanner did not return a complete report.") from exc


def read_report(report):
    tools = []
    for item in report["scan_results"]:
        finding = item["findings"]["yara_analyzer"]
        if item["status"] != "completed" or not isinstance(item["is_safe"], bool):
            raise ValueError("incomplete tool scan")
        tools.append({
            "name": item["tool_name"],
            "safe": item["is_safe"],
            "severity": finding["severity"],
            "threats": ", ".join(finding["threat_names"]),
            "description": item["tool_description"],
        })
    if not tools:
        raise ValueError("no tools scanned")
    return tools


def show_scan():
    print(colors.heading("Cisco MCP Scanner"))
    print(f"  Server: {SERVER}")
    print("  The first run downloads the scanner and can take a minute.\n", flush=True)
    tools = scan_server()

    width = max(len(tool["name"]) for tool in tools)
    for tool in tools:
        result = "SAFE" if tool["safe"] else f"UNSAFE  {tool['severity']}  {tool['threats']}"
        name, result = aid_runner.terminal_text(f"{tool['name']:<{width}}"), aid_runner.terminal_text(result)
        print(f"  {name}  {colors.paint(result, colors.GREEN if tool['safe'] else colors.RED)}")
    for tool in tools:
        if not tool["safe"]:
            title = f"What {aid_runner.terminal_text(tool['name'])} tells the assistant"
            print(f"\n{colors.heading(title)}")
            text = " ".join(aid_runner.terminal_text(tool["description"]).split())
            print(fill(text, width=72, initial_indent="  ", subsequent_indent="  "))
