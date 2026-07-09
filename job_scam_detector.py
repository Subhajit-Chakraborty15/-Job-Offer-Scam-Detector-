#!/usr/bin/env python3
"""
job_scam_detector.py
----------------------
A rule-based detector that scores a job offer / recruitment message for
common fraud red flags — no API keys, no internet, no cost.

WHY THIS MATTERS RIGHT NOW:
Fake job offer scams have surged globally, especially targeting students
and fresh graduates on LinkedIn, WhatsApp, and email. Common patterns:
  - "Registration fee" or "security deposit" required before joining
  - Salary wildly above market rate for the role/experience described
  - Communication only via WhatsApp/Telegram, never a company email domain
  - Urgency and pressure tactics ("limited seats", "offer expires today")
  - Requests for sensitive info (Aadhaar, bank details, OTP) before hiring
  - Vague job descriptions with generic corporate buzzwords
  - Unprofessional grammar/formatting from a supposedly major company

This tool flags these patterns and gives a transparent risk score with
the exact reasons — useful for job seekers, career counselors, college
placement cells, or anyone forwarding a suspicious "offer" to check first.

IMPORTANT: This is a heuristic screening aid, NOT a legal or definitive
fraud determination. Always verify independently (call the company's
official number, check the official careers page) before making decisions.

Usage:
    python3 job_scam_detector.py message.txt
    python3 job_scam_detector.py message.txt --verbose

Author: Subhajit (MIT License — fork, extend, use freely)
"""

import argparse
import re
import sys

# Each rule: (pattern(s), weight, human-readable reason)
# Weights are illustrative, not scientifically calibrated — tune as needed.
RULES = [
    (
        [r"\bregistration fee\b", r"\bsecurity deposit\b", r"\bprocessing fee\b",
         r"\brefundable amount\b", r"\bpay.{0,15}(before|to confirm|to secure)\b"],
        30, "Asks for payment before/to confirm the job (major red flag — legitimate employers never charge candidates)"
    ),
    (
        [r"\bwhatsapp\b.{0,30}\bonly\b", r"\bcontact.{0,15}whatsapp\b", r"\btelegram\b"],
        20, "Pushes communication to WhatsApp/Telegram instead of official company channels"
    ),
    (
        [r"\baadhaar\b", r"\bbank account\b", r"\botp\b", r"\bcvv\b", r"\bdebit card\b", r"\bcredit card\b"],
        25, "Requests sensitive personal/financial information upfront"
    ),
    (
        [r"\blimited seats\b", r"\boffer expires\b", r"\bact now\b", r"\bhurry\b",
         r"\bwithin 24 hours\b", r"\bimmediate joining only\b"],
        15, "Uses urgency/pressure tactics common in scams"
    ),
    (
        [r"\bwork from home\b.{0,20}\b(earn|salary)\b.{0,15}(lakh|lpa|\$)\s*\d",
         r"\bno experience\b.{0,20}\bhigh salary\b", r"\bearn (up to )?\$?\d{3,}.{0,10}per day\b"],
        20, "Unrealistic pay claims relative to role/effort described"
    ),
    (
        [r"@gmail\.com", r"@yahoo\.com", r"@outlook\.com"],
        10, "Recruiter using a free personal email domain instead of an official company domain"
    ),
    (
        [r"\bdear (candidate|applicant|sir/madam)\b", r"\bcongratulations you have been selected\b"],
        10, "Generic greeting / pre-written 'selected' message with no personalization or interview step"
    ),
]

# Patterns that reduce suspicion if present (legitimate process signals).
POSITIVE_SIGNALS = [
    (r"\binterview\b.{0,20}\bscheduled\b", "Mentions a scheduled interview process"),
    (r"\boffer letter\b.{0,20}\bhr\b", "References a formal HR offer letter process"),
    (r"\bbackground verification\b", "Mentions standard background verification (normal for real hiring)"),
]


def analyze(text: str):
    text_lower = text.lower()
    score = 0
    triggered_reasons = []

    for patterns, weight, reason in RULES:
        for pattern in patterns:
            if re.search(pattern, text_lower):
                score += weight
                triggered_reasons.append((reason, weight))
                break  # count each rule category once

    positive_notes = []
    for pattern, note in POSITIVE_SIGNALS:
        if re.search(pattern, text_lower):
            positive_notes.append(note)

    score = min(score, 100)
    return score, triggered_reasons, positive_notes


def risk_label(score: int) -> str:
    if score >= 60:
        return "HIGH RISK — strong signs of a scam"
    elif score >= 30:
        return "MODERATE RISK — several red flags, verify carefully"
    elif score > 0:
        return "LOW RISK — minor flags, likely fine but stay alert"
    else:
        return "NO FLAGS DETECTED — no common scam patterns found"


def print_report(score, reasons, positive_notes, verbose):
    print("=" * 55)
    print("  JOB OFFER SCAM RISK REPORT")
    print("=" * 55)
    print(f"\nRisk score: {score}/100")
    print(f"Verdict: {risk_label(score)}\n")

    if reasons:
        print(f"⚠️  Red flags detected ({len(reasons)}):")
        for reason, weight in sorted(reasons, key=lambda x: -x[1]):
            print(f"   - {reason}" + (f"  [+{weight}]" if verbose else ""))
    else:
        print("⚠️  No red flags detected in the rule set.")

    if positive_notes:
        print(f"\n✅ Reassuring signals found ({len(positive_notes)}):")
        for note in positive_notes:
            print(f"   - {note}")

    print("\nReminder: This is a heuristic aid, not a verdict. Always verify")
    print("independently — check the company's official careers page, call")
    print("their listed HR number, and never pay money to 'secure' a job.\n")


def main():
    parser = argparse.ArgumentParser(
        description="Analyze a job offer / recruitment message for scam red flags."
    )
    parser.add_argument("message_file", help="Path to a .txt file containing the job message")
    parser.add_argument("--verbose", action="store_true", help="Show point weight per flag")
    args = parser.parse_args()

    try:
        with open(args.message_file, encoding="utf-8", errors="ignore") as f:
            text = f.read()
    except FileNotFoundError:
        print(f"Error: file '{args.message_file}' not found.")
        sys.exit(1)

    score, reasons, positive_notes = analyze(text)
    print_report(score, reasons, positive_notes, args.verbose)


if __name__ == "__main__":
    main()
