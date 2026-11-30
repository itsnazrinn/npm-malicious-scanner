#!/usr/bin/env python3
"""
attacker_server.py - A SAFE, local "attacker control panel" (C2-style).

Starts a local web server that:
  * serves a live panel at http://127.0.0.1:8777/  (auto-refreshing)
  * receives POSTs at /collect and shows the "stolen" data arriving live

This mimics how a real attacker would collect exfiltrated data - BUT it
runs only on 127.0.0.1 (your own machine) and the victim sends a FAKE
token. Nothing real is stolen and nothing leaves your computer.

Usage (terminal 1):
  python demo/attacker_server.py
Then open http://127.0.0.1:8777 in a browser and run the victim
(demo/run_victim.py) in a second terminal.
"""

import datetime
import html
import http.server
import json
import sys

PORT = 8777
LOOT = []  # captured entries


PANEL_CSS = """
  body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0b0e13;
    color:#e6edf3;margin:0;padding:28px}
  h1{font-size:22px;margin:0 0 2px;color:#ff5c6c}
  .sub{color:#7d8795;font-size:13px;margin:0 0 20px}
  .pill{display:inline-block;background:#161b22;border:1px solid #222c37;
    border-radius:20px;padding:4px 12px;font-size:12px;color:#7d8795;margin-bottom:18px}
  table{width:100%;border-collapse:collapse;background:#111722;border:1px solid #222c37;
    border-radius:10px;overflow:hidden}
  th,td{padding:12px 14px;text-align:left;font-size:13px;border-bottom:1px solid #1b2430}
  th{background:#161b22;color:#7d8795;text-transform:uppercase;font-size:11px;letter-spacing:.5px}
  td.tok{font-family:monospace;color:#ff8f9a}
  tr:last-child td{border-bottom:none}
  .empty{color:#7d8795;padding:24px;text-align:center}
  .count{color:#ff5c6c;font-weight:700}
  .foot{margin-top:16px;color:#55606e;font-size:11px}
"""


def panel_html():
    rows = ""
    for e in reversed(LOOT):
        rows += (f"<tr><td>{html.escape(e['time'])}</td>"
                 f"<td>{html.escape(e['host'])}</td>"
                 f"<td>{html.escape(e.get('type','?'))}</td>"
                 f"<td class='tok'>{html.escape(e['stolen'])}</td></tr>")
    body = (rows if rows else
            "<tr><td class='empty' colspan='4'>Waiting for victims... "
            "run demo/run_victim.py</td></tr>")
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<meta http-equiv="refresh" content="2">
<title>Exfiltration Monitor (DEMO)</title><style>{PANEL_CSS}</style></head>
<body>
  <h1>&#9760; Exfiltration Monitor</h1>
  <p class="sub">Local demonstration panel &middot; 127.0.0.1 only &middot; fake data</p>
  <div class="pill">Captured credentials: <span class="count">{len(LOOT)}</span></div>
  <table>
    <tr><th>Time</th><th>Victim host</th><th>Type</th><th>Stolen secret</th></tr>
    {body}
  </table>
  <p class="foot">SAFE DEMO - tokens are fake, nothing leaves this machine.
  See docs/ETHICS.md</p>
</body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def do_GET(self):
        if self.path.startswith("/data"):
            self._send(200, json.dumps(LOOT), "application/json")
        else:
            self._send(200, panel_html())

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", "replace")
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            obj = {"stolen": raw, "host": "?"}
        entry = {
            "time": datetime.datetime.now().strftime("%H:%M:%S"),
            "host": obj.get("host", "?"),
            "type": obj.get("type", "?"),
            "stolen": obj.get("stolen", "?"),
        }
        LOOT.append(entry)
        print(f"[+] CAPTURED from {entry['host']} [{entry['type']}]: {entry['stolen']}")
        self._send(200, "ok", "text/plain")

    def log_message(self, *a):
        pass


def main():
    try:
        srv = http.server.HTTPServer(("127.0.0.1", PORT), Handler)
    except OSError:
        print(f"Port {PORT} is busy. Close the other process or change PORT.")
        sys.exit(1)
    print("=" * 56)
    print("  ATTACKER CONTROL PANEL (SAFE DEMO)")
    print(f"  Open in a browser:  http://127.0.0.1:{PORT}")
    print("  Then run (terminal 2):  python demo/run_victim.py")
    print("  Stop with Ctrl+C.")
    print("=" * 56)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
