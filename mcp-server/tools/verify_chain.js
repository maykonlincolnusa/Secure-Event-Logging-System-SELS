const crypto = require("crypto");

let input = "";

process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  input += chunk;
});

process.stdin.on("end", () => {
  try {
    const { chain = [] } = JSON.parse(input || "{}");
    if (!Array.isArray(chain)) {
      throw new Error("`chain` must be an array");
    }

    let valid = true;
    for (let i = 1; i < chain.length; i++) {
      const prevHash = crypto
        .createHash("sha256")
        .update(String(chain[i - 1].data))
        .digest("hex");

      if (prevHash !== chain[i].prevHash) {
        valid = false;
        break;
      }
    }

    const result = {
      status: "ok",
      tool: "verify_chain",
      timestamp: new Date().toISOString(),
      output: { valid },
    };

    process.stdout.write(JSON.stringify(result));
  } catch (error) {
    process.stderr.write(`Invalid input: ${error.message}`);
    process.exitCode = 1;
  }
});
