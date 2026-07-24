#!/usr/bin/env python3
"""
AI Classifier — PRJ-04
Uses Groq LLM to classify emails as phishing
or legitimate with an explanation.
Author: Lohith
"""

import os
import json
import requests

# ── API Configuration ─────────────────────────────────────
GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "")
GROQ_URL     = "https://api.groq.com/openai/v1/chat/completions"
MODEL        = "llama-3.3-70b-versatile"


def classify_email(raw_email, technical_analysis):
    """
    Send the email and technical findings to the LLM.
    Returns a structured classification with confidence score.
    """
    if not GROQ_API_KEY:
        return {
            "classification": "ERROR",
            "confidence":      0,
            "explanation":     "GROQ_API_KEY not set.",
            "threat_type":     "unknown",
            "recommended_action": "Set the API key"
        }

    # Build a rich prompt with all available evidence
    analysis  = technical_analysis
    indicators = "\n".join(
        f"- {ind}" for ind in analysis.get("indicators", [])
    )
    urls_found = "\n".join(
        f"- {url}" for url in analysis.get("urls", [])[:5]
    )
    headers    = analysis.get("headers", {})

    prompt = f"""You are a cybersecurity expert specializing in 
email phishing detection. Analyze this email and provide 
a structured assessment.

EMAIL HEADERS:
From:     {headers.get('From', 'unknown')}
To:       {headers.get('To', 'unknown')}
Subject:  {headers.get('Subject', 'unknown')}
Reply-To: {headers.get('Reply-To', 'none')}

TECHNICAL INDICATORS DETECTED:
{indicators if indicators else 'None detected'}

URLS IN EMAIL:
{urls_found if urls_found else 'None found'}

EMAIL BODY:
{raw_email[500:1200] if len(raw_email) > 500 else raw_email}

AUTOMATED ANALYSIS SCORES:
- Urgency phrases found: {analysis.get('urgency_count', 0)}
- Sensitive data requested: {analysis.get('sensitive_count', 0)} types
- Domain spoofing indicators: {analysis.get('spoofing_count', 0)}
- URLs found: {analysis.get('url_count', 0)}

Based on ALL of this information provide your analysis in 
this EXACT JSON format (respond with JSON only, no other text):

{{
  "classification": "PHISHING" or "LEGITIMATE" or "SUSPICIOUS",
  "confidence": <number 0-100>,
  "threat_type": "credential_harvesting" or "malware_delivery" or "spear_phishing" or "business_email_compromise" or "legitimate" or "spam",
  "risk_level": "CRITICAL" or "HIGH" or "MEDIUM" or "LOW",
  "explanation": "<2-3 sentences explaining your classification>",
  "key_indicators": ["<indicator 1>", "<indicator 2>", "<indicator 3>"],
  "recommended_action": "<one clear action for the recipient>",
  "safe_to_open": false or true
}}"""

    response_text = _call_groq_api(prompt)

    # Parse the JSON response
    try:
        # Strip any markdown code fences if present
        clean = response_text.strip()
        if clean.startswith("```"):
            clean = clean.split("```")[1]
            if clean.startswith("json"):
                clean = clean[4:]
        result = json.loads(clean.strip())
        return result
    except json.JSONDecodeError:
        # If JSON parsing fails return a structured error
        return {
            "classification":    "SUSPICIOUS",
            "confidence":         50,
            "explanation":        response_text[:300],
            "threat_type":       "unknown",
            "risk_level":        "MEDIUM",
            "key_indicators":    [],
            "recommended_action":"Manual review recommended",
            "safe_to_open":      False
        }


def _call_groq_api(prompt):
    """Make the API call to Groq."""
    if not GROQ_API_KEY:
        return '{"error": "No API key"}'

    headers = {
        "Authorization": f"Bearer {GROQ_API_KEY}",
        "Content-Type":  "application/json"
    }
    payload = {
        "model":       MODEL,
        "max_tokens":  500,
        "temperature": 0.1,
        "messages": [
            {
                "role":    "system",
                "content": (
                    "You are a cybersecurity expert specializing in "
                    "phishing email detection. Always respond with "
                    "valid JSON only. No markdown, no explanation "
                    "outside the JSON."
                )
            },
            {
                "role":    "user",
                "content": prompt
            }
        ]
    }

    try:
        response = requests.post(
            GROQ_URL,
            headers=headers,
            json=payload,
            timeout=30
        )
        response.raise_for_status()
        data = response.json()
        return data["choices"][0]["message"]["content"]
    except requests.exceptions.ConnectionError:
        return '{"error": "No internet connection"}'
    except requests.exceptions.Timeout:
        return '{"error": "API timeout"}'
    except Exception as e:
        return f'{{"error": "{str(e)}"}}'


def print_classification(result):
    """Print a formatted AI classification report."""
    icons = {
        "PHISHING":   "🚨 PHISHING",
        "SUSPICIOUS": "⚠️  SUSPICIOUS",
        "LEGITIMATE": "✅ LEGITIMATE",
        "ERROR":      "❌ ERROR"
    }

    label = icons.get(
        result.get("classification", "ERROR"),
        "❓ UNKNOWN"
    )

    print("\n" + "═" * 55)
    print("  AI CLASSIFICATION RESULT")
    print("═" * 55)
    print(f"  Verdict     : {label}")
    print(f"  Confidence  : {result.get('confidence', 0)}%")
    print(f"  Risk Level  : {result.get('risk_level', 'UNKNOWN')}")
    print(f"  Threat Type : {result.get('threat_type', 'unknown')}")
    print(f"  Safe to open: {'No ❌' if not result.get('safe_to_open', True) else 'Yes ✅'}")

    if result.get("explanation"):
        print(f"\n  EXPLANATION:")
        print(f"  {result['explanation']}")

    if result.get("key_indicators"):
        print(f"\n  KEY INDICATORS:")
        for ind in result["key_indicators"]:
            print(f"  • {ind}")

    if result.get("recommended_action"):
        print(f"\n  RECOMMENDED ACTION:")
        print(f"  → {result['recommended_action']}")

    print("═" * 55)


if __name__ == "__main__":
    print("\n[*] Testing AI classifier...\n")
    sample = """
From: security@paypa1-support.com
Subject: URGENT: Your account has been limited!

Click here immediately: http://paypa1-security.xyz/verify
Your account will be closed in 24 hours.
Please provide your credit card number to verify.
"""
    fake_analysis = {
        "headers":       {"From": "security@paypa1-support.com",
                          "Subject": "URGENT: Your account has been limited!"},
        "urls":          ["http://paypa1-security.xyz/verify"],
        "indicators":    ["Urgency language found",
                          "Requests credit card",
                          "Suspicious domain"],
        "urgency_count":  3,
        "sensitive_count":1,
        "spoofing_count": 2,
        "url_count":      1
    }
    result = classify_email(sample, fake_analysis)
    print_classification(result)
