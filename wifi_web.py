import glob
import json
import os
from flask import Flask, jsonify, render_template_string, send_from_directory

import wifi_guard

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HISTORY_DIR = os.path.join(BASE_DIR, "history")
os.makedirs(HISTORY_DIR, exist_ok=True)

app = Flask(__name__)
app.config["DEBUG"] = False

HTML_PAGE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Wi-Fi Guard Local Dashboard</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 24px; background: #11161d; color: #e6edf3; }
    button { padding: 10px 16px; font-size: 14px; cursor: pointer; background: #238636; color: #fff; border: 0; border-radius: 6px; }
    a.btn { display: inline-block; padding: 10px 14px; margin-left: 8px; background: #1f6feb; color: #fff; text-decoration: none; border-radius: 6px; font-size: 14px; }
    pre { background: #161b22; padding: 16px; border-radius: 8px; border: 1px solid #30363d; overflow-x: auto; white-space: pre-wrap; }
    .meta { color: #8b949e; margin-bottom: 14px; }
  </style>
</head>
<body>
  <h2>Wi-Fi Guard Local Dashboard (127.0.0.1)</h2>
  <p class="meta">Local host monitoring only. Host scan data stays on this computer.</p>
  <button id="scanBtn" onclick="runScan()">Run New Scan</button>
  <a class="btn" href="/download-pdf">Download Latest PDF</a>
  <h3>Latest Report</h3>
  <pre id="report">Click "Run New Scan" or load latest snapshot...</pre>
  <h3>Saved History Snapshots</h3>
  <ul id="history"></ul>
  <script>
    async function refreshHistory() {
      const res = await fetch('/api/history');
      const items = await res.json();
      const ul = document.getElementById('history');
      ul.innerHTML = '';
      items.forEach(name => {
        const li = document.createElement('li');
        const a = document.createElement('a');
        a.href = '#';
        a.style.color = '#58a6ff';
        a.textContent = name;
        a.onclick = async (e) => {
          e.preventDefault();
          const sRes = await fetch('/api/history/' + encodeURIComponent(name));
          const data = await sRes.json();
          document.getElementById('report').textContent = JSON.stringify(data, null, 2);
        };
        li.appendChild(a);
        ul.appendChild(li);
      });
    }

    async function runScan() {
      const btn = document.getElementById('scanBtn');
      btn.disabled = true;
      btn.textContent = 'Scanning...';
      try {
        const res = await fetch('/api/scan', { method: 'POST' });
        const data = await res.json();
        document.getElementById('report').textContent = data.report_text;
        await refreshHistory();
      } finally {
        btn.disabled = false;
        btn.textContent = 'Run New Scan';
      }
    }

    refreshHistory();
  </script>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(HTML_PAGE)


@app.route("/api/scan", methods=["POST"])
def api_scan():
    baseline_path = os.path.join(BASE_DIR, "baseline.json")
    pdf_path = os.path.join(BASE_DIR, "wifi_snapshot.pdf")

    snap = wifi_guard.build_snapshot()
    diffs = None
    if os.path.exists(baseline_path):
        try:
            with open(baseline_path, "r", encoding="utf-8") as f:
                diffs = wifi_guard.compare_snapshots(json.load(f), snap)
        except Exception as exc:
            diffs = [f"Baseline read error: {exc}"]

    with open(baseline_path, "w", encoding="utf-8") as f:
        json.dump(snap, f, indent=2)

    stamp = snap["timestamp"].replace(":", "-")
    hist_file = os.path.join(HISTORY_DIR, f"snapshot_{stamp}.json")
    with open(hist_file, "w", encoding="utf-8") as f:
        json.dump(snap, f, indent=2)

    lines = wifi_guard.build_report_lines(snap, diffs=diffs)
    wifi_guard.export_pdf(lines, pdf_path)
    return jsonify({"report_text": "\n".join(lines), "snapshot_file": os.path.basename(hist_file)})


@app.route("/api/history")
def api_history():
    files = sorted(glob.glob(os.path.join(HISTORY_DIR, "snapshot_*.json")), reverse=True)
    return jsonify([os.path.basename(p) for p in files[:30]])


@app.route("/api/history/<filename>")
def api_history_item(filename):
    safe_name = os.path.basename(filename)
    if not safe_name.startswith("snapshot_") or not safe_name.endswith(".json"):
        return jsonify({"error": "Invalid snapshot name"}), 400
    full_path = os.path.join(HISTORY_DIR, safe_name)
    if not os.path.exists(full_path):
        return jsonify({"error": "Not found"}), 404
    with open(full_path, "r", encoding="utf-8") as f:
        return jsonify(json.load(f))


@app.route("/download-pdf")
def download_pdf():
    return send_from_directory(BASE_DIR, "wifi_snapshot.pdf", as_attachment=True)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)