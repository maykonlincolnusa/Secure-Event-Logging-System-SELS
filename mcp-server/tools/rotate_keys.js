let input = "";

process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  input += chunk;
});

process.stdin.on("end", () => {
  try {
    const { keys = [] } = JSON.parse(input || "{}");
    if (!Array.isArray(keys)) {
      throw new Error("`keys` must be an array");
    }

    const rotated = keys.map((key) => ({
      key,
      rotated_at: new Date().toISOString(),
    }));

    const result = {
      status: "ok",
      tool: "rotate_keys",
      timestamp: new Date().toISOString(),
      output: rotated,
    };

    process.stdout.write(JSON.stringify(result));
  } catch (error) {
    process.stderr.write(`Invalid input: ${error.message}`);
    process.exitCode = 1;
  }
});
