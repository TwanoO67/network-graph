"""Flask web server — serves the UI and exposes scan/topology API with SSE."""

import json
import threading
import time
from flask import Flask, jsonify, request, send_from_directory, Response

from scanner import NetworkScanner

app = Flask(__name__, static_folder="static")
scanner = NetworkScanner()
_scan_thread: threading.Thread | None = None


@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.route("/api/scan", methods=["POST"])
def start_scan():
    global _scan_thread
    if scanner.status == "scanning":
        return jsonify({"error": "Scan already in progress"}), 409

    data = request.get_json(silent=True) or {}
    subnet = data.get("subnet") or None

    _scan_thread = threading.Thread(target=scanner.scan, args=(subnet,), daemon=True)
    _scan_thread.start()
    return jsonify({"status": "started"})


@app.route("/api/topology")
def topology():
    return jsonify(scanner.get_graph())


@app.route("/api/status")
def status():
    return jsonify({
        "status": scanner.status,
        "progress": scanner.progress,
        "msg": scanner.progress_msg,
        "node_count": len(scanner._nodes),
        "edge_count": len(scanner._edges),
    })


@app.route("/api/events")
def events():
    """Server-Sent Events stream — pushes live scan updates to the browser."""
    def generate():
        last_progress = -1
        while True:
            p = scanner.progress
            s = scanner.status
            if p != last_progress or s == "done":
                payload = json.dumps({
                    "status": s,
                    "progress": p,
                    "msg": scanner.progress_msg,
                    "node_count": len(scanner._nodes),
                    "edge_count": len(scanner._edges),
                })
                yield f"data: {payload}\n\n"
                last_progress = p
                if s in ("done", "error", "idle"):
                    # Send full graph then close
                    graph_payload = json.dumps({"graph": scanner.get_graph()})
                    yield f"data: {graph_payload}\n\n"
                    return
            time.sleep(0.4)

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


if __name__ == "__main__":
    print("\n  Network Graph  →  http://localhost:5000\n")
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
