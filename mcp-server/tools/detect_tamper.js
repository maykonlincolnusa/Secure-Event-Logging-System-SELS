const crypto = require("crypto");

let input = "";

process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  input += chunk;
});

process.stdin.on("end", () => {
  try {
    const { original = "", received = "" } = JSON.parse(input || "{}");

    const h1 = crypto.createHash("sha256").update(String(original)).digest("hex");
    const h2 = crypto.createHash("sha256").update(String(received)).digest("hex");

    const result = {
      status: "ok",
      tool: "detect_tamper",
      timestamp: new Date().toISOString(),
      output: {
        original_hash: h1,
        received_hash: h2,
        tampered: h1 !== h2,
      },
    };

    process.stdout.write(JSON.stringify(result));
  } catch (error) {
    process.stderr.write(`Invalid input: ${error.message}`);
    process.exitCode = 1;
  }
});
