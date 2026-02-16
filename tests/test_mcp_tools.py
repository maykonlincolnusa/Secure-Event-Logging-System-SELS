import json
import shutil
import subprocess
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = PROJECT_ROOT / "mcp-server" / "tools"

NODE_BIN = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE_BIN is None, reason="node is not installed")


def run_tool(name: str, payload: dict) -> dict:
    command = [NODE_BIN, str(TOOLS_DIR / f"{name}.js")]
    process = subprocess.run(
        command,
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=False,
        cwd=PROJECT_ROOT,
    )
    assert process.returncode == 0, f"{name} failed: {process.stderr}"
    return json.loads(process.stdout)


def test_all_mcp_tools_return_valid_json():
    payload = {
        "original": "ABC",
        "received": "ABC",
        "chain": [{"data": "data1", "prevHash": "0"}],
        "logs": [{"timestamp": "2026-02-11", "level": "info", "message": "log1"}],
        "keys": ["key1", "key2"],
        "threat_level": "MEDIUM",
    }
    tools = [
        "detect_tamper",
        "verify_chain",
        "simulate_attack",
        "forensic_analysis",
        "generate_compliance_report",
        "rotate_keys",
        "ingest_logs",
        "incident_response",
    ]

    for tool_name in tools:
        output = run_tool(tool_name, payload)
        assert output["status"] == "ok"
        assert output["tool"] == tool_name
        assert "timestamp" in output
        assert "output" in output

