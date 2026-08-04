# Phishing Email Analyzer

A lightweight Python CLI tool for analyzing suspicious `.eml` email messages and assigning a phishing risk score.

## What it does

The script can:

- Parse `.eml` files
- Extract sender and header metadata
- Inspect SPF/DKIM/DMARC indications
- Extract URLs and domains
- Detect URL obfuscation patterns
- Detect suspicious keywords
- Count attachments and identify risky file types
- Generate a phishing risk score from `0` to `100`

## Project files

- `phishing_email_analyzer.py` — main analyzer script
- `sample_email.eml` — small example email used for testing

## Requirements

- Python 3.9+
- Standard library only

## Usage

Analyze a single file:

```bash
python phishing_email_analyzer.py sample_email.eml
```

Analyze multiple files or a directory:

```bash
python phishing_email_analyzer.py .\samples\*.eml
```

Output JSON:

```bash
python phishing_email_analyzer.py sample_email.eml --json
```

## Example output

```text
sample_email.eml: 76/100 (high)
  Subject: Urgent: Verify your account immediately
  SPF/DKIM/DMARC: fail/fail/fail
  URLs found: 2
  Suspicious keywords: urgent, immediately, click here, verify your account, your account has been locked, invoice
  Attachments: 0
```

## Notes

This project is intended as a simple starter analyzer for phishing email triage. It can be extended with live reputation lookups, WHOIS checks, or API-backed URL inspection.
