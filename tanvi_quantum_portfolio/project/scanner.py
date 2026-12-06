
import argparse
import csv
import json
import re
from pathlib import Path

# Directories that should not be scanned
SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".idea"
}

# File extensions supported by the scanner
EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx",
    ".java", ".c", ".h", ".cpp", ".go",
    ".rs", ".php", ".rb", ".cs", ".yaml",
    ".yml", ".json", ".toml", ".ini",
    ".conf", ".env", ".txt"
}

# Cryptographic detection rules
RULES = [
    {
        "name": "RSA",
        "category": "Public-key encryption/signatures",
        "severity": "High",
        "pattern": re.compile(
            r"\bRSA\b|rsa_(?:encrypt|decrypt|sign|verify|generate)",
            re.I
        ),
        "recommendation": (
            "Inventory RSA usage. Evaluate ML-KEM for key "
            "establishment or ML-DSA for digital signatures, "
            "depending on the application."
        )
    },
    {
        "name": "ECC / ECDSA / ECDH",
        "category": "Elliptic-curve cryptography",
        "severity": "High",
        "pattern": re.compile(
            r"\b(?:ECDSA|ECDH|ECC|secp256k1|P-256|"
            r"prime256v1|Ed25519|X25519|SECP256R1)\b|"
            r"\bec\.(?:generate|derive|ECDSA|ECDH)",
            re.I
        ),
        "recommendation": (
            "Review elliptic-curve key establishment and signature "
            "dependencies. Evaluate ML-KEM for key establishment "
            "and ML-DSA or SLH-DSA for signatures."
        )
    },
    {
        "name": "Diffie-Hellman",
        "category": "Classical key exchange",
        "severity": "High",
        "pattern": re.compile(
            r"\b(?:Diffie[- ]Hellman|DH(?:_|\b)|ffdhe\d+)\b",
            re.I
        ),
        "recommendation": (
            "Inventory classical Diffie-Hellman key exchange "
            "and evaluate ML-KEM migration."
        )
    },
    {
        "name": "DSA",
        "category": "Classical digital signatures",
        "severity": "High",
        "pattern": re.compile(
            r"(?<!ML-)(?<!SLH-)\bDSA\b|"
            r"\bdsa_(?:sign|verify|generate)",
            re.I
        ),
        "recommendation": (
            "Review classical DSA signature usage and evaluate "
            "ML-DSA or SLH-DSA."
        )
    },
    {
        "name": "MD5 / SHA-1",
        "category": "Legacy hash algorithms",
        "severity": "Review",
        "pattern": re.compile(
            r"\b(?:MD5|SHA-?1)\b",
            re.I
        ),
        "recommendation": (
            "Review hash usage and replace obsolete algorithms "
            "where appropriate. This is a separate hash-security "
            "issue, not the same as Shor-vulnerable public-key crypto."
        )
    }
]


def is_comment_only(line):
    """Identify common full-line comment formats."""
    stripped = line.strip()

    return (
        stripped.startswith("#")
        or stripped.startswith("//")
        or stripped.startswith("/*")
        or stripped.startswith("*")
    )


def should_skip(path, scanner_file):
    """Check whether a file should be excluded."""
    if not path.is_file():
        return True

    if path.resolve() == scanner_file:
        return True

    if path.suffix.lower() not in EXTENSIONS:
        return True

    if path.name.startswith("quantumshield") and (
        path.suffix.lower() in {".json", ".csv"}
    ):
        return True

    if any(part in SKIP_DIRS for part in path.parts):
        return True

    return False


def scan(root):
    """Scan a directory for potential cryptographic references."""
    findings = []
    scanner_file = Path(__file__).resolve()

    for path in root.rglob("*"):

        if should_skip(path, scanner_file):
            continue

        try:
            lines = path.read_text(
                encoding="utf-8",
                errors="ignore"
            ).splitlines()

        except OSError:
            continue

        for line_number, line in enumerate(lines, 1):

            # Ignore full-line comments
            if is_comment_only(line):
                continue

            for rule in RULES:

                if rule["pattern"].search(line):
                    findings.append({
                        "file": str(path.relative_to(root)),
                        "line": line_number,
                        "finding": rule["name"],
                        "category": rule["category"],
                        "severity": rule["severity"],
                        "code_excerpt": line.strip()[:240],
                        "recommendation": rule["recommendation"]
                    })

    return findings


def build_summary(findings):
    """Build algorithm-wise finding counts."""
    algorithm_counts = {}

    for item in findings:
        algorithm = item["finding"]

        algorithm_counts[algorithm] = (
            algorithm_counts.get(algorithm, 0) + 1
        )

    severity_counts = {
        severity: sum(
            item["severity"] == severity
            for item in findings
        )
        for severity in ["High", "Review"]
    }

    return {
        "total_references": len(findings),
        "algorithm_counts": algorithm_counts,
        "severity_counts": severity_counts
    }


def export_json(report, output_path):
    """Export scan results as JSON."""
    output_path.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )


def export_csv(findings, output_path):
    """Export scan results as CSV."""
    fields = [
        "file",
        "line",
        "finding",
        "category",
        "severity",
        "code_excerpt",
        "recommendation"
    ]

    with output_path.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fields
        )

        writer.writeheader()
        writer.writerows(findings)


def main():
    parser = argparse.ArgumentParser(
        description="QuantumShield PQC migration scanner"
    )

    parser.add_argument(
        "directory",
        nargs="?",
        default=".",
        help="Directory to scan"
    )

    parser.add_argument(
        "--out",
        default="quantumshield-report",
        help="Output filename prefix"
    )

    args = parser.parse_args()
    root = Path(args.directory).resolve()

    if not root.is_dir():
        parser.error(f"Not a directory: {root}")

    findings = scan(root)

    report = {
        "scan_root": str(root),
        "summary": build_summary(findings),
        "finding_count": len(findings),
        "findings": findings,
        "limitations": (
            "Pattern-based detection only. Findings require "
            "manual review and do not prove vulnerability "
            "or PQC readiness."
        )
    }

    json_path = Path(args.out + ".json")
    csv_path = Path(args.out + ".csv")

    export_json(report, json_path)
    export_csv(findings, csv_path)

    print("\nQUANTUMSHIELD SCAN RESULTS")
    print("--------------------------")

    print(f"Total findings: {len(findings)}")

    for severity, count in (
        report["summary"]["severity_counts"].items()
    ):
        print(f"{severity}: {count}")

    print("\nALGORITHM SUMMARY")
    print("-----------------")

    for algorithm, count in (
        report["summary"]["algorithm_counts"].items()
    ):
        print(f"{algorithm}: {count}")

    print(f"\nJSON report: {json_path.resolve()}")
    print(f"CSV report:  {csv_path.resolve()}")

    print("\nNote: Pattern-based findings require manual review.")
    print("This scanner does not prove vulnerability or PQC readiness.")


if __name__ == "__main__":
    main()
