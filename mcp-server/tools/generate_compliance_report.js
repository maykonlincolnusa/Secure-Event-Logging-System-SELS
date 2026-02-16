let input = "";

process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  input += chunk;
});

process.stdin.on("end", () => {
  try {
    const { logs = [] } = JSON.parse(input || "{}");
    if (!Array.isArray(logs)) {
      throw new Error("`logs` must be an array");
    }

    const report = logs.map((entry) => ({
      timestamp: entry.timestamp,
      level: entry.level,
      message: entry.message,
    }));

    const result = {
      status: "ok",
      tool: "generate_compliance_report",
      timestamp: new Date().toISOString(),
      output: report,
    };

    process.stdout.write(JSON.stringify(result));
  } catch (error) {
    process.stderr.write(`Invalid input: ${error.message}`);
    process.exitCode = 1;
  }
});
