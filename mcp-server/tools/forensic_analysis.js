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

    const summary = {
      total: logs.length,
      errors: logs.filter((item) => String(item.level).toLowerCase() === "error").length,
    };

    const result = {
      status: "ok",
      tool: "forensic_analysis",
      timestamp: new Date().toISOString(),
      output: summary,
    };

    process.stdout.write(JSON.stringify(result));
  } catch (error) {
    process.stderr.write(`Invalid input: ${error.message}`);
    process.exitCode = 1;
  }
});
