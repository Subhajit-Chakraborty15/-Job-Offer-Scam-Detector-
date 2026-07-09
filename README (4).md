# Job Offer Scam Detector

A **rule-based, fully offline** scanner that scores job offers / recruitment
messages for common fraud red flags — no API keys, no internet dependency,
no cost, ever.

## Why this matters right now
Fake job offer scams have surged sharply — especially ones targeting
students and fresh graduates via WhatsApp, email, and LinkedIn DMs. Common
patterns: upfront "registration fees," WhatsApp-only recruiters, unrealistic
work-from-home salaries, and urgency pressure ("limited seats, act now").
Placement cells, career counselors, and individual job seekers can use this
to get a quick, transparent first-pass risk read before responding.

## What it checks for
- Requests for payment before/to confirm a job
- Push to WhatsApp/Telegram instead of official channels
- Requests for sensitive info (Aadhaar, bank details, OTP) upfront
- Urgency/pressure language
- Unrealistic salary claims for the effort/experience described
- Recruiter using a free personal email (Gmail/Yahoo) instead of a company domain
- Generic "you have been selected" messages with no real interview step

It also recognizes **reassuring signals** (scheduled interviews, formal
offer letters, background verification mentions) to reduce false positives
on legitimate offers.

## Usage
```bash
python3 job_scam_detector.py message.txt
python3 job_scam_detector.py message.txt --verbose   # shows point weight per flag
```

Two sample messages are included in `sample_emails/` — one clearly
suspicious, one legitimate — so you can see the contrast immediately.

## Example output (suspicious message)
```
Risk score: 85/100
Verdict: HIGH RISK — strong signs of a scam

⚠️  Red flags detected (5):
   - Asks for payment before/to confirm the job...
   - Pushes communication to WhatsApp/Telegram...
   - Uses urgency/pressure tactics...
   - Recruiter using a free personal email domain...
   - Generic greeting / pre-written 'selected' message...
```

## Important disclaimer
This is a **heuristic screening aid**, not a legal or definitive fraud
determination. Always independently verify any job offer — check the
company's official careers page and call their listed HR number. Never
pay money to "secure" a job; legitimate employers do not charge candidates.

## Ideas to extend
- Add a web UI (Flask/Streamlit) so non-technical users can paste a message directly
- Expand rules with region-specific scam patterns (different countries have different tactics)
- Add a confidence-weighted scoring model trained on a labeled dataset of real scam reports

## License
MIT — use freely, extend it, share it. If this saves someone from a scam, that's the point.
