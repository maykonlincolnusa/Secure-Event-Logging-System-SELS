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

    const result = {
      status: "ok",
      tool: "ingest_logs",
      timestamp: new Date().toISOString(),
      output: { ingested: logs.length },
    };

    process.stdout.write(JSON.stringify(result));
  } catch (error) {
    process.stderr.write(`Invalid input: ${error.message}`);
    process.exitCode = 1;
  }
});
