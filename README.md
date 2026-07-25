# AI Phishing Email Analyzer — PRJ-04

![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=flat-square&logo=python&logoColor=white)
![AI](https://img.shields.io/badge/AI-Groq_LLM-purple?style=flat-square)
![Status](https://img.shields.io/badge/Status-Complete-brightgreen?style=flat-square)

> A Python tool that analyzes emails for phishing indicators using both rule-based technical analysis and an AI classifier, producing a structured threat assessment with confidence scores and recommended actions.

## Pipeline

```
Raw Email → Header Parser → URL Analyzer → AI Classifier → Threat Report
```

## Usage

```bash
# Analyze a file with AI
python3 analyzer.py --file email.txt --ai

# Run full demo on all sample emails
python3 analyzer.py --demo --ai

# Interactive mode — paste email directly
python3 analyzer.py --interactive --ai

# Save a report to file
python3 analyzer.py --file email.txt --ai --save
```

## Components

| File | Purpose |
|---|---|
| email_parser.py | Header extraction, URL finder, spoofing detection |
| url_analyzer.py | Risk scoring on each URL found |
| ai_classifier.py | Groq LLM classification with confidence score |
| analyzer.py | Master tool combining all three layers |

## Sample Output

```
  Verdict     : PHISHING
  Confidence  : 97%
  Threat Type : credential_harvesting
  Safe to open: No

  EXPLANATION:
  Email spoofs PayPal using a misspelled domain
  (paypa1 vs paypal) and requests sensitive financial
  data including credit card and SSN via email.

  KEY INDICATORS:
  • Misspelled domain (paypa1 instead of paypal)
  • Requests credit card and SSN via email
  • Suspicious .xyz TLD on destination URL
  • Reply-To redirects to .ru domain
```

## What I Learned
- Email header structure and how spoofing works
- URL risk analysis and domain spoofing techniques
- Regex for parsing structured text
- LLM API integration with structured JSON output
- How to combine rule-based and AI-based detection
- The anatomy of real phishing attacks

## Skills Demonstrated
Python · Regex · LLM APIs · Security Analysis · Threat Detection
