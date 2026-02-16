import json
import subprocess
from pathlib import Path
from typing import Any

TOOLS = [
    "detect_tamper",
    "verify_chain",
    "simulate_attack",
    "forensic_analysis",
    "generate_compliance_report",
    "rotate_keys",
    "ingest_logs",
    "incident_response",
]

BASE_DIR = Path(__file__).parent
TOOLS_DIR = BASE_DIR / "tools"


def run_tool(tool_name: str, input_data: dict[str, Any]) -> dict[str, Any]:
    if tool_name not in TOOLS:
        raise ValueError(f"Unknown tool: {tool_name}")

    script = TOOLS_DIR / f"{tool_name}.js"
    process = subprocess.Popen(
        ["node", str(script)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    stdout, stderr = process.communicate(input=json.dumps(input_data).encode("utf-8"))
    if process.returncode != 0:
        raise RuntimeError(f"Tool {tool_name} failed: {stderr.decode('utf-8')}")

    return json.loads(stdout.decode("utf-8"))


if __name__ == "__main__":
    sample_input = {
        "original": "ABC",
        "received": "ABC",
        "chain": [{"data": "data1", "prevHash": "0"}],
        "logs": [{"timestamp": "2026-02-11", "level": "info", "message": "log1"}],
        "keys": ["key1", "key2"],
        "threat_level": "MEDIUM",
    }

    for tool in TOOLS:
        result = run_tool(tool, sample_input)
        print(tool, "output:", result)
