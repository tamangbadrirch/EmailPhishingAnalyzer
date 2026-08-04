#!/usr/bin/env python3
"""Phishing Email Analyzer.

Analyze one or more .eml files and produce a phishing risk score.

Example:
    python phishing_email_analyzer.py sample.eml
    python phishing_email_analyzer.py samples/*.eml --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple
from urllib.parse import urlparse, unquote


SUSPICIOUS_KEYWORDS = [
    "urgent", "immediately", "click here", "verify your account", "suspended",
    "confirm password", "update your details", "your account has been locked",
    "invoice", "payment", "wire transfer", "secure", "confidential", "limited time",
    "winner", "claim your prize", "action required", "final warning",
]

MALICIOUS_EXTENSIONS = {".exe", ".js", ".vbs", ".jar", ".bat", ".cmd", ".ps1", ".scr", ".lnk"}


@dataclass
class AttachmentInfo:
    filename: str
    content_type: str
    sha256: str
    size: int


def extract_text(message: Any) -> str:
    """Return the best plain-text representation of an email body."""
    parts: List[str] = []
    if message.is_multipart():
        for part in message.walk():
            ctype = part.get_content_type()
            if ctype == "text/plain":
                payload = part.get_payload(decode=True)
                if payload:
                    parts.append(payload.decode(errors="ignore"))
            elif ctype == "text/html":
                payload = part.get_payload(decode=True)
                if payload:
                    parts.append(payload.decode(errors="ignore"))
    else:
        payload = message.get_payload(decode=True)
        if payload:
            parts.append(payload.decode(errors="ignore"))
    return "\n".join(parts)


def extract_sender_info(message: Any) -> Dict[str, Any]:
    from_hdr = message.get("From", "")
    sender_hdr = message.get("Sender", "")
    reply_to_hdr = message.get("Reply-To", "")
    return_path = message.get("Return-Path", "")

    addresses = [from_hdr, sender_hdr, reply_to_hdr, return_path]
    parsed = []
    for value in addresses:
        name, email = parseaddr(value)
        if email:
            parsed.append({"raw": value, "name": name, "email": email, "domain": email.split("@")[-1].lower()})

    return {
        "from": from_hdr,
        "sender": sender_hdr,
        "reply_to": reply_to_hdr,
        "return_path": return_path,
        "parsed": parsed,
    }


def auth_results_summary(message: Any) -> Dict[str, Any]:
    auth_header = message.get("Authentication-Results", "")
    spf = "unknown"
    dkim = "unknown"
    dmarc = "unknown"

    if auth_header:
        auth_lower = auth_header.lower()
        if "spf=" in auth_lower:
            spf = "pass" if "spf=pass" in auth_lower else "fail"
        if "dkim=" in auth_lower:
            dkim = "pass" if "dkim=pass" in auth_lower else "fail"
        if "dmarc=" in auth_lower:
            dmarc = "pass" if "dmarc=pass" in auth_lower else "fail"

    return {
        "authentication_results": auth_header,
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
    }


def extract_urls(text: str) -> List[str]:
    pattern = re.compile(r"https?://[^\s\]><)]+", re.IGNORECASE)
    return [match.group(0).rstrip(".,;:'\"`)") for match in pattern.finditer(text)]


def detect_url_obfuscation(url: str) -> Dict[str, Any]:
    reasons: List[str] = []
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path

    if parsed.scheme not in {"http", "https"}:
        reasons.append("non-http(s) scheme")
    if hostname and hostname.count(".") == 0:
        reasons.append("host without DNS dot")
    if "@" in parsed.netloc:
        reasons.append("userinfo confusion (@)")
    if "%" in url:
        reasons.append("percent encoding")
    if "//" in path:
        reasons.append("double-slash in path")
    if "xn--" in hostname:
        reasons.append("punycode hostname")

    # Suspicion based on hostname path confusion and obfuscated domain label
    decoded = unquote(hostname)
    if decoded != hostname and len(decoded) > len(hostname):
        reasons.append("unicode/percent-decoded host")

    return {
        "url": url,
        "obfuscated": bool(reasons),
        "reasons": reasons,
        "hostname": hostname,
        "ip_like": bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", hostname or "")),
    }


def extract_domains_from_urls(urls: Iterable[str]) -> List[str]:
    domains = []
    for url in urls:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if host:
            domains.append(host.lower())
    return domains


def hash_attachment(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def extract_attachments(message: Any) -> List[AttachmentInfo]:
    results: List[AttachmentInfo] = []
    if not message.is_multipart():
        return results

    for part in message.walk():
        if part.is_attachment():
            filename = part.get_filename() or "attachment"
            payload = part.get_payload(decode=True) or b""
            results.append(
                AttachmentInfo(
                    filename=filename,
                    content_type=part.get_content_type(),
                    sha256=hash_attachment(payload),
                    size=len(payload),
                )
            )
    return results


def suspicious_keyword_hits(text: str) -> List[str]:
    hits = []
    lowered = text.lower()
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in lowered:
            hits.append(keyword)
    return hits


def compute_score(features: Dict[str, Any]) -> int:
    score = 0

    # SPF / DKIM / DMARC status
    for auth_name in ("spf", "dkim", "dmarc"):
        status = features.get(auth_name, "unknown")
        if status == "fail":
            score += 15
        elif status == "unknown":
            score += 10

    # Header-level anomalies
    if features.get("sender_address_mismatch"):
        score += 20
    if features.get("reply_to_mismatch"):
        score += 8
    if features.get("header_anomaly_count"):
        score += min(features["header_anomaly_count"] * 4, 16)

    # URLs and domain behavior
    if features.get("url_count", 0) > 0:
        score += min(features["url_count"] * 3, 15)
    if features.get("obfuscated_url_count", 0) > 0:
        score += min(features["obfuscated_url_count"] * 12, 35)
    if features.get("contains_ip_domain"):
        score += 10
    if features.get("domain_reputation_low"):
        score += 12

    # Attachments
    if features.get("attachment_count", 0) > 0:
        score += min(features["attachment_count"] * 5, 20)
    if features.get("suspicious_attachment_count", 0) > 0:
        score += min(features["suspicious_attachment_count"] * 12, 30)

    # Keywords
    suspicious_hit_count = features.get("suspicious_keyword_count", 0)
    if suspicious_hit_count:
        score += min(suspicious_hit_count * 5, 25)

    score = max(0, min(score, 100))
    return score


def analyze_email(path: str) -> Dict[str, Any]:
    msg_bytes = Path(path).read_bytes()
    message = BytesParser(policy=policy.default).parsebytes(msg_bytes)

    text = extract_text(message)
    urls = extract_urls(text + "\n" + message.as_string())
    url_obfuscations = [detect_url_obfuscation(url) for url in urls]
    obfuscated_urls = [item for item in url_obfuscations if item["obfuscated"]]

    sender_info = extract_sender_info(message)
    auth_results = auth_results_summary(message)

    parsed_from = sender_info["parsed"]
    from_domain = parsed_from[0]["domain"] if parsed_from else ""
    reply_to_domain = ""
    return_path_domain = ""
    if len(parsed_from) > 1:
        reply_to_domain = parsed_from[2]["domain"] if len(parsed_from) > 2 else ""
        return_path_domain = parsed_from[3]["domain"] if len(parsed_from) > 3 else ""

    sender_address_mismatch = bool(from_domain and reply_to_domain and from_domain != reply_to_domain)
    reply_to_mismatch = bool(from_domain and return_path_domain and from_domain != return_path_domain)

    header_anomaly_count = 0
    header_anomaly_count += int(message.get("X-Authentication-Warning") is not None)
    header_anomaly_count += int(message.get("X-Mailer") is not None and "Microsoft" in (message.get("X-Mailer") or ""))
    header_anomaly_count += int(message.get("Subject", "").startswith("Re:"))

    attachments = extract_attachments(message)
    suspicious_attachment_count = sum(
        1 for a in attachments if Path(a.filename).suffix.lower() in MALICIOUS_EXTENSIONS
    )

    domain_list = extract_domains_from_urls(urls)
    contains_ip_domain = any(re.match(r"^\d+\.\d+\.\d+\.\d+$", domain) for domain in domain_list)

    suspicious_keyword_hits_list = suspicious_keyword_hits(text + "\n" + message.get("Subject", ""))
    suspicious_keyword_count = len(suspicious_keyword_hits_list)

    features = {
        "spf": auth_results["spf"],
        "dkim": auth_results["dkim"],
        "dmarc": auth_results["dmarc"],
        "sender_address_mismatch": sender_address_mismatch,
        "reply_to_mismatch": reply_to_mismatch,
        "header_anomaly_count": header_anomaly_count,
        "url_count": len(urls),
        "obfuscated_url_count": len(obfuscated_urls),
        "contains_ip_domain": contains_ip_domain,
        "domain_reputation_low": bool(obfuscated_urls) or contains_ip_domain,
        "attachment_count": len(attachments),
        "suspicious_attachment_count": suspicious_attachment_count,
        "suspicious_keyword_count": suspicious_keyword_count,
        "suspicious_keywords": suspicious_keyword_hits_list,
        "urls": urls,
        "attachments": [asdict(item) for item in attachments],
        "subject": message.get("Subject", ""),
        "sender_info": sender_info,
        "auth": auth_results,
        "uri_obfuscation_details": obfuscated_urls,
    }

    risk_score = compute_score(features)
    outcome = "high" if risk_score >= 70 else "medium" if risk_score >= 40 else "low"

    return {
        "path": path,
        "risk_score": risk_score,
        "risk_level": outcome,
        "features": features,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Analyze suspicious email messages for phishing indicators.")
    parser.add_argument("paths", nargs="+", help="One or more .eml files or directories containing .eml files.")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of human-readable text.")
    return parser.parse_args()


def collect_eml_files(paths: List[str]) -> List[str]:
    seen = set()
    files: List[str] = []
    for raw_path in paths:
        target = Path(raw_path)
        if target.is_dir():
            for file in target.rglob("*.eml"):
                if str(file) not in seen:
                    seen.add(str(file))
                    files.append(str(file))
        elif target.is_file() and target.suffix.lower() == ".eml":
            if str(target) not in seen:
                seen.add(str(target))
                files.append(str(target))
    return files


def print_summary(results: List[Dict[str, Any]]) -> None:
    for result in results:
        print(f"{result['path']}: {result['risk_score']}/100 ({result['risk_level']})")
        features = result["features"]
        print(f"  Subject: {features['subject'] or '(no subject)'}")
        print(f"  SPF/DKIM/DMARC: {features['spf']}/{features['dkim']}/{features['dmarc']}")
        print(f"  URLs found: {features['url_count']}")
        print(f"  Suspicious keywords: {', '.join(features['suspicious_keywords']) or 'none'}")
        print(f"  Attachments: {features['attachment_count']}")
        if features["uri_obfuscation_details"]:
            print("  URL obfuscation details:")
            for item in features["uri_obfuscation_details"]:
                print(f"    - {item['url']} -> {', '.join(item['reasons']) or 'no explicit reason'}")


def main() -> int:
    args = parse_args()
    files = collect_eml_files(args.paths)
    if not files:
        print("No .eml files were found.", file=sys.stderr)
        return 1

    results = [analyze_email(file) for file in files]
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print_summary(results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
