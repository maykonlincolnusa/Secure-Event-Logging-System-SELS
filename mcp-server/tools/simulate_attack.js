let input = "";

process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  input += chunk;
});

process.stdin.on("end", () => {
  try {
    const parsed = JSON.parse(input || "{}");
    const chain = Array.isArray(parsed.chain) ? parsed.chain : [];

    if (chain.length > 0 && typeof chain[0] === "object" && chain[0] !== null) {
      chain[0].data = "ALTERED_DATA";
    }

    const result = {
      status: "ok",
      tool: "simulate_attack",
      timestamp: new Date().toISOString(),
      output: { chain },
    };

    process.stdout.write(JSON.stringify(result));
  } catch (error) {
    process.stderr.write(`Invalid input: ${error.message}`);
    process.exitCode = 1;
  }
});
