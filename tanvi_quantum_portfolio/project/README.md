
# QuantumShield v1.0

### Post-Quantum Cryptography (PQC) Migration Assessment Tool

QuantumShield is a Python-based prototype that scans source code for references to classical cryptographic algorithms and highlights areas that may require review as organisations prepare for the post-quantum cryptography transition.

It provides a web-based dashboard to visualise findings and export scan reports.

## Key Features

- **Cryptographic detection:** Identifies references to RSA, ECC, ECDSA, ECDH, Diffie-Hellman and DSA.
- **Legacy hash detection:** Flags MD5 and SHA-1 for additional security review.
- **Severity classification:** Groups findings into High and Review categories.
- **Migration recommendations:** Suggests evaluating post-quantum algorithms such as ML-KEM, ML-DSA and SLH-DSA.
- **Interactive dashboard:** Displays findings, algorithm distribution and severity summaries.
- **Report generation:** Exports scan results in JSON and CSV formats.
- **Flask API:** Connects the Python scanner to the web dashboard.

## Technology Stack

- Python
- Flask
- HTML
- CSS
- JavaScript
- JSON
- CSV

## Project Structure

```text
QuantumShield/
│
├── app.py
├── scanner.py
├── dashboard.html
├── sample_crypto.py
├── README.md
│
├── quantumshield-latest.json
└── quantumshield-latest.csv
```

*The JSON and CSV files are generated scan reports.*

## How It Works

1. The user initiates a scan through the dashboard.
2. The Flask backend executes the Python scanner.
3. The scanner analyses supported source and configuration files.
4. Detected cryptographic references are classified and assessed.
5. Results are returned to the dashboard.
6. Reports can be downloaded in JSON and CSV formats.

## Installation and Setup

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd QuantumShield
```

### 2. Install dependencies

```bash
python -m pip install flask
```

### 3. Start the application

```bash
python app.py
```

### 4. Open the dashboard

Visit:

```text
http://127.0.0.1:5000
```

Click **Scan Project** to run a scan.

## Sample Testing

The project includes `sample_crypto.py`, which contains intentional RSA and ECC references to demonstrate scanner detection.

Example test result:

| Metric           | Result |
| ---------------- | -----: |
| Total references |      3 |
| RSA references   |      2 |
| ECC references   |      1 |
| High priority    |      3 |
| Review required  |      0 |

These are detected code references, not confirmed vulnerabilities.

## Post-Quantum Cryptography Context

QuantumShield highlights classical cryptographic references that may need assessment in preparation for the transition to post-quantum cryptography.

Its recommendations include evaluating:

- **ML-KEM:** For post-quantum key establishment.
- **ML-DSA:** For post-quantum digital signatures.
- **SLH-DSA:** As a hash-based digital signature alternative.

## Limitations

- Detection is pattern-based and may produce false positives or miss unsupported coding patterns.
- Findings require manual technical review.
- A detected algorithm reference does not automatically indicate an exploitable vulnerability.
- The tool does not perform a complete cryptographic audit or certify post-quantum readiness.

## Project Objective

To explore practical cryptographic discovery, post-quantum migration awareness, Python automation and web-based security reporting.

**QuantumShield v1.0 — A Post-Quantum Cryptography Migration Assessment Prototype.**
