#!/usr/bin/env python3
"""
URL Analyzer — PRJ-04
Analyses URLs found in emails for
suspicious characteristics.
Author: Lohith
"""

import re
from urllib.parse import urlparse, parse_qs

# ── Known suspicious TLDs ─────────────────────────────────
SUSPICIOUS_TLDS = [
    ".xyz", ".ru", ".cn", ".tk", ".ml",
    ".ga", ".cf", ".gq", ".top", ".click",
    ".download", ".zip", ".info"
]

# ── Known legitimate domains ──────────────────────────────
LEGIT_DOMAINS = [
    "google.com", "gmail.com", "microsoft.com",
    "apple.com", "amazon.com", "github.com",
    "linkedin.com", "paypal.com", "twitter.com",
    "facebook.com", "instagram.com", "youtube.com"
]

# ── Phishing keywords in URLs ─────────────────────────────
PHISHING_KEYWORDS = [
    "verify", "secure", "update", "confirm",
    "login", "signin", "account", "suspend",
    "limited", "urgent", "validate", "billing",
    "payment", "credential", "authenticate"
]


def analyze_url(url):
    """
    Analyze a single URL for suspicious characteristics.
    Returns a dict of findings.
    """
    findings = []
    risk_score = 0

    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path   = parsed.path.lower()
        query  = parsed.query.lower()
        scheme = parsed.scheme.lower()
    except Exception:
        return {"url": url, "error": "Could not parse URL",
                "risk_score": 5, "findings": ["Malformed URL"]}

    # ── Check 1: HTTP vs HTTPS ────────────────────────────
    if scheme == "http":
        findings.append("Uses HTTP (not HTTPS) — no encryption")
        risk_score += 2

    # ── Check 2: Suspicious TLD ───────────────────────────
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            findings.append(f"Suspicious TLD: {tld}")
            risk_score += 3

    # ── Check 3: IP address instead of domain ─────────────
    ip_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
    if ip_pattern.match(domain):
        findings.append(
            f"URL uses IP address instead of domain name: {domain}"
        )
        risk_score += 4

    # ── Check 4: Very long URL ────────────────────────────
    if len(url) > 100:
        findings.append(
            f"Unusually long URL ({len(url)} chars) — "
            f"may be hiding the real destination"
        )
        risk_score += 1

    # ── Check 5: Multiple subdomains ─────────────────────
    parts = domain.split(".")
    if len(parts) > 3:
        findings.append(
            f"Multiple subdomains: {domain} — "
            f"could be disguising real domain"
        )
        risk_score += 2

    # ── Check 6: Domain mimics legitimate service ─────────
    for legit in LEGIT_DOMAINS:
        legit_base = legit.split(".")[0]
        if legit_base in domain and domain != legit:
            findings.append(
                f"Domain mimics {legit}: {domain}"
            )
            risk_score += 4

    # ── Check 7: Phishing keywords in URL ─────────────────
    full_url_lower = url.lower()
    found_keywords = [
        kw for kw in PHISHING_KEYWORDS
        if kw in full_url_lower
    ]
    if found_keywords:
        findings.append(
            f"Phishing keywords in URL: {', '.join(found_keywords)}"
        )
        risk_score += len(found_keywords)

    # ── Check 8: Email in URL ─────────────────────────────
    email_in_url = re.search(r'[\w.]+@[\w.]+', query)
    if email_in_url:
        findings.append(
            f"Email address embedded in URL: {email_in_url.group()}"
        )
        risk_score += 2

    # ── Check 9: Character substitution in domain ─────────
    substitutions = {"0": "o", "1": "l", "3": "e",
                     "4": "a", "5": "s"}
    for num, letter in substitutions.items():
        if num in domain:
            findings.append(
                f"Possible character substitution "
                f"({num} for {letter}) in domain: {domain}"
            )
            risk_score += 2
            break

    # ── Determine risk level ──────────────────────────────
    if risk_score >= 8:
        risk_level = "CRITICAL"
    elif risk_score >= 5:
        risk_level = "HIGH"
    elif risk_score >= 3:
        risk_level = "MEDIUM"
    elif risk_score >= 1:
        risk_level = "LOW"
    else:
        risk_level = "CLEAN"

    return {
        "url":        url,
        "domain":     domain,
        "scheme":     scheme,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings":   findings
    }


def analyze_urls(url_list):
    """Analyze a list of URLs and return results."""
    results = []
    for url in url_list:
        result = analyze_url(url)
        results.append(result)
    results.sort(key=lambda x: x["risk_score"], reverse=True)
    return results


def print_url_analysis(results):
    """Print formatted URL analysis results."""
    print(f"\n  URL ANALYSIS ({len(results)} URLs):")
    print("  " + "─" * 51)
    for r in results:
        icon = {
            "CRITICAL": "🚨",
            "HIGH":     "🔴",
            "MEDIUM":   "🟠",
            "LOW":      "🟡",
            "CLEAN":    "✅"
        }.get(r["risk_level"], "❓")

        print(f"\n  {icon} [{r['risk_level']:8s}] "
              f"Score: {r['risk_score']}")
        print(f"     URL: {r['url'][:65]}")
        for finding in r["findings"]:
            print(f"     ⚠  {finding}")


if __name__ == "__main__":
    test_urls = [
        "http://paypa1-security-update.xyz/verify?user=test@gmail.com",
        "https://192.168.1.1/login/admin",
        "https://github.com/user/repo",
        "http://secure-paypal-account-verify.com/login"
    ]
    print("\n[*] Testing URL Analyzer...\n")
    results = analyze_urls(test_urls)
    print_url_analysis(results)
