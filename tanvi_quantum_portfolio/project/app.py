
from pathlib import Path
import subprocess
import sys
import json

from flask import Flask, jsonify, send_from_directory

# Project directory
BASE_DIR = Path(__file__).resolve().parent

# Scanner and dashboard paths
SCANNER = BASE_DIR / "scanner.py"
DASHBOARD = BASE_DIR / "dashboard.html"

# Report output
REPORT_PREFIX = "quantumshield-latest"
REPORT_JSON = BASE_DIR / f"{REPORT_PREFIX}.json"
REPORT_CSV = BASE_DIR / f"{REPORT_PREFIX}.csv"

app = Flask(__name__)


@app.route("/")
def home():
    """Serve the QuantumShield dashboard."""
    return send_from_directory(BASE_DIR, "dashboard.html")


@app.route("/api/scan", methods=["POST"])
def run_scan():
    """Run the Python scanner and return its JSON report."""

    if not SCANNER.is_file():
        return jsonify({
            "error": "Scanner file not found."
        }), 500

    command = [
        sys.executable,
        str(SCANNER),
        str(BASE_DIR),
        "--out",
        str(BASE_DIR / REPORT_PREFIX)
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120,
            cwd=BASE_DIR
        )

        if result.returncode != 0:
            return jsonify({
                "error": "Scanner execution failed.",
                "details": result.stderr[-3000:]
            }), 500

        if not REPORT_JSON.is_file():
            return jsonify({
                "error": "Scanner did not generate a JSON report."
            }), 500

        with REPORT_JSON.open(
            "r",
            encoding="utf-8"
        ) as report_file:
            report = json.load(report_file)

        report["execution_output"] = result.stdout

        return jsonify(report)

    except subprocess.TimeoutExpired:
        return jsonify({
            "error": "Scan timed out."
        }), 504

    except (OSError, json.JSONDecodeError) as error:
        return jsonify({
            "error": str(error)
        }), 500


@app.route("/api/report/json")
def download_json():
    """Download the latest JSON report."""

    if not REPORT_JSON.is_file():
        return jsonify({
            "error": "No scan report available. Run a scan first."
        }), 404

    return send_from_directory(
        BASE_DIR,
        REPORT_JSON.name,
        as_attachment=True
    )


@app.route("/api/report/csv")
def download_csv():
    """Download the latest CSV report."""

    if not REPORT_CSV.is_file():
        return jsonify({
            "error": "No scan report available. Run a scan first."
        }), 404

    return send_from_directory(
        BASE_DIR,
        REPORT_CSV.name,
        as_attachment=True
    )


if __name__ == "__main__":
    print("\nQUANTUMSHIELD WEB APPLICATION")
    print("-----------------------------")
    print("Dashboard: http://127.0.0.1:5000")
    print("Press CTRL+C to stop the server.\n")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
