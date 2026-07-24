#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════
  AI Phishing Email Analyzer  |  PRJ-04
  Author  : Lohith
  GitHub  : github.com/veerlohith7-lang
  Stack   : Python, Regex, Groq LLM
═══════════════════════════════════════════════════
"""

import os
import sys
import argparse
from datetime import datetime

from email_parser   import analyze_email, print_parse_results
from url_analyzer   import analyze_urls, print_url_analysis
from ai_classifier  import classify_email, print_classification


def analyze_file(filepath, use_ai=True, save_report=False):
    """
    Full analysis pipeline for a single email file.
    """
    try:
        with open(filepath, "r", encoding="utf-8",
                  errors="ignore") as f:
            raw_email = f.read()
    except FileNotFoundError:
        print(f"\n[-] File not found: {filepath}")
        return None

    print("\n" + "═" * 55)
    print(f"  PHISHING ANALYZER — PRJ-04 | Lohith")
    print("═" * 55)
    print(f"  File    : {filepath}")
    print(f"  Size    : {len(raw_email)} characters")
    print(f"  AI mode : {'Enabled' if use_ai else 'Disabled'}")
    print(f"  Time    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("═" * 55)

    # Step 1 — Technical analysis
    print("\n[1/3] Running technical analysis...")
    tech_analysis = analyze_email(raw_email)
    print_parse_results(tech_analysis)

    # Step 2 — URL analysis
    print("\n[2/3] Analyzing URLs...")
    if tech_analysis["urls"]:
        url_results = analyze_urls(tech_analysis["urls"])
        print_url_analysis(url_results)
    else:
        print("  No URLs found in email.")
        url_results = []

    # Step 3 — AI classification
    ai_result = None
    if use_ai:
        print("\n[3/3] Running AI classification...")
        ai_result = classify_email(raw_email, tech_analysis)
        print_classification(ai_result)
    else:
        print("\n[3/3] AI classification skipped")
        print("  Run with --ai flag to enable")

    # Build final verdict
    final_verdict = _build_verdict(
        tech_analysis, url_results, ai_result
    )
    print(f"\n{'═' * 55}")
    print(f"  FINAL VERDICT: {final_verdict}")
    print(f"{'═' * 55}\n")

    # Save report if requested
    if save_report:
        _save_report(filepath, tech_analysis,
                     url_results, ai_result, final_verdict)

    return {
        "technical": tech_analysis,
        "urls":      url_results,
        "ai":        ai_result,
        "verdict":   final_verdict
    }


def analyze_text(email_text, use_ai=True):
    """Analyze raw email text directly (not from a file)."""
    print("\n[1/3] Running technical analysis...")
    tech_analysis = analyze_email(email_text)
    print_parse_results(tech_analysis)

    print("\n[2/3] Analyzing URLs...")
    if tech_analysis["urls"]:
        url_results = analyze_urls(tech_analysis["urls"])
        print_url_analysis(url_results)
    else:
        url_results = []

    ai_result = None
    if use_ai:
        print("\n[3/3] Running AI classification...")
        ai_result = classify_email(email_text, tech_analysis)
        print_classification(ai_result)

    verdict = _build_verdict(tech_analysis, url_results, ai_result)
    print(f"\n  FINAL VERDICT: {verdict}\n")
    return verdict


def _build_verdict(tech, urls, ai_result):
    """
    Combine technical and AI signals into a final verdict.
    AI takes priority if available and confident.
    """
    if ai_result and ai_result.get("confidence", 0) >= 70:
        classification = ai_result.get("classification", "UNKNOWN")
        confidence     = ai_result.get("confidence", 0)
        return f"{classification} ({confidence}% AI confidence)"

    # Fall back to rule-based verdict
    score = 0
    score += tech.get("urgency_count",  0) * 1
    score += tech.get("sensitive_count",0) * 3
    score += tech.get("spoofing_count", 0) * 4

    max_url_risk = 0
    for url in urls:
        if url.get("risk_score", 0) > max_url_risk:
            max_url_risk = url.get("risk_score", 0)
    score += max_url_risk

    if score >= 12:
        return "PHISHING — High confidence (rule-based)"
    elif score >= 6:
        return "SUSPICIOUS — Manual review recommended"
    elif score >= 2:
        return "POSSIBLY SUSPICIOUS — Low risk indicators"
    else:
        return "LIKELY LEGITIMATE — No major indicators"


def _save_report(filepath, tech, urls, ai, verdict):
    """Save analysis to a text report file."""
    os.makedirs("reports", exist_ok=True)
    timestamp   = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_name = f"reports/analysis_{timestamp}.txt"

    with open(report_name, "w") as f:
        f.write("PHISHING EMAIL ANALYSIS REPORT\n")
        f.write(f"Generated: {datetime.now()}\n")
        f.write(f"File: {filepath}\n\n")
        f.write(f"FINAL VERDICT: {verdict}\n\n")
        f.write("TECHNICAL INDICATORS:\n")
        for ind in tech.get("indicators", []):
            f.write(f"  - {ind}\n")
        f.write(f"\nURLs Found: {len(urls)}\n")
        for url in urls:
            f.write(
                f"  [{url.get('risk_level','?')}] "
                f"{url.get('url','')[:80]}\n"
            )
        if ai:
            f.write(f"\nAI Classification: "
                    f"{ai.get('classification','?')} "
                    f"({ai.get('confidence',0)}%)\n")
            f.write(f"AI Explanation: {ai.get('explanation','')}\n")

    print(f"\n  [+] Report saved → {report_name}")


def interactive_mode(use_ai=True):
    """
    Paste or type an email directly into the terminal
    for instant analysis.
    """
    print("\n[*] Interactive mode — paste email below")
    print("    Type END on a new line when done\n")
    lines = []
    while True:
        try:
            line = input()
            if line.strip().upper() == "END":
                break
            lines.append(line)
        except EOFError:
            break

    email_text = "\n".join(lines)
    if email_text.strip():
        analyze_text(email_text, use_ai)
    else:
        print("No email text entered.")


def run_demo(use_ai=True):
    """
    Analyze all sample emails automatically.
    """
    samples = [
        "sample_emails/phishing1.txt",
        "sample_emails/phishing2.txt",
        "sample_emails/legit1.txt"
    ]

    results = []
    for filepath in samples:
        print(f"\n{'#' * 60}")
        print(f"  Analyzing: {filepath}")
        print(f"{'#' * 60}")
        result = analyze_file(filepath, use_ai=use_ai)
        if result:
            results.append({
                "file":    filepath,
                "verdict": result["verdict"]
            })

    print("\n" + "═" * 55)
    print("  BATCH ANALYSIS SUMMARY")
    print("═" * 55)
    for r in results:
        print(f"  {r['file']:<40} → {r['verdict']}")
    print("═" * 55)


def main():
    parser = argparse.ArgumentParser(
        description="AI Phishing Email Analyzer — PRJ-04 by Lohith",
        epilog=(
            "Examples:\n"
            "  python3 analyzer.py --file email.txt --ai\n"
            "  python3 analyzer.py --demo --ai\n"
            "  python3 analyzer.py --interactive\n"
            "  python3 analyzer.py --file email.txt --save"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--file",        help="Path to email file")
    parser.add_argument("--ai",          action="store_true",
                        help="Enable AI classification via Groq")
    parser.add_argument("--demo",        action="store_true",
                        help="Analyze all sample emails")
    parser.add_argument("--interactive", action="store_true",
                        help="Paste email text interactively")
    parser.add_argument("--save",        action="store_true",
                        help="Save report to file")
    args = parser.parse_args()

    if args.demo:
        run_demo(use_ai=args.ai)
    elif args.interactive:
        interactive_mode(use_ai=args.ai)
    elif args.file:
        analyze_file(args.file, use_ai=args.ai,
                     save_report=args.save)
    else:
        print("\n  Usage:")
        print("  python3 analyzer.py --demo --ai")
        print("  python3 analyzer.py --file sample_emails/phishing1.txt --ai")
        print("  python3 analyzer.py --interactive")
        print("\n  Run --help for all options\n")


if __name__ == "__main__":
    main()
