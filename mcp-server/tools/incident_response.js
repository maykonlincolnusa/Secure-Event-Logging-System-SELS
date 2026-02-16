let input = "";

process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  input += chunk;
});

process.stdin.on("end", () => {
  try {
    const incident = JSON.parse(input || "{}");
    const threatLevel = String(incident.threat_level || "LOW").toUpperCase();

    const actions = [];
    if (threatLevel === "HIGH") {
      actions.push("Isolate system");
      actions.push("Rotate credentials");
      actions.push("Notify SOC");
    } else if (threatLevel === "MEDIUM") {
      actions.push("Increase monitoring");
      actions.push("Create incident ticket");
    } else {
      actions.push("Log and monitor");
    }

    const result = {
      status: "ok",
      tool: "incident_response",
      timestamp: new Date().toISOString(),
      output: {
        threat_level: threatLevel,
        executed_actions: actions,
      },
    };

    process.stdout.write(JSON.stringify(result));
  } catch (error) {
    process.stderr.write(`Invalid input: ${error.message}`);
    process.exitCode = 1;
  }
});
