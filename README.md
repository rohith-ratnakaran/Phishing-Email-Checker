# Phishing Email Checker

A Python tool that analyzes a saved email file (.eml) and scores how likely it is to be phishing. It never opens links or runs attachments. It only reads them.

## What it checks
- **Sender tricks:** Reply-To or Return-Path domain different from the From domain, and a display name that hides a different email address.
- **Email authentication:** SPF, DKIM, and DMARC results in the headers. A failure means the sender may be faked.
- **Links:** link text that shows one website but goes to another, shortened URLs, raw IP addresses, @ signs in URLs, lookalike (punycode) domains, suspicious top level domains, too many subdomains, very long URLs, and unencrypted http links.
- **Wording:** urgent or pressuring phrases like "verify now" or "account suspended".
- **Attachments:** risky file types (.exe, .scr, .js, macro documents and more), double extensions like invoice.pdf.exe, and the SHA-256 hash of every attachment.
- **Optional VirusTotal lookup:** checks attachment hashes and links against VirusTotal.

## How the score works
Each warning sign adds points. At the end you get a verdict:
- 0 to 3: low risk
- 4 to 7: suspicious
- 8 or more: high risk

## Requirements
- Python 3
- The requests library: `pip install requests`

## Optional: VirusTotal key
Without a key, the tool still runs all the other checks. To turn on VirusTotal lookups, get a free key at virustotal.com (sign up, open your profile, copy the API key), then set it in the terminal:

    export VT_KEY=yourkey

If you prefer, you can edit the code: find `vt_key = os.getenv("VT_KEY")` in the main function and replace it with `vt_key = "your_real_key_here"`.

**Warning: never upload the edited file to GitHub. Anyone could see and use your key.**

## How to save an email as .eml
- Gmail: open the email, click the three dots, then "Download message".
- Outlook: open the email, then File, Save As, and choose .eml or .msg.
- Thunderbird: right click the email and choose "Save As".

## Usage
    python3 phishing_email_checker.py email.eml

## Example output
    Analyzing email.eml
    From:    PayPal Support <support@paypa1-secure.xyz>
    Subject: Urgent: verify your account now

    Findings
    --------------------------------------------------
    [+2] SPF check did not pass (sender may be spoofed)
    [+3] Link text shows paypal.com but really goes to paypa1-secure.xyz
    [+1] Suspicious top level domain: paypa1-secure.xyz
    [+3] Urgent or pressuring wording: urgent, verify now
    --------------------------------------------------
    Risk score: 9
    Verdict: HIGH RISK, very likely phishing. Do not click or open anything.

## Disclaimer
For learning and defensive security use only. A low score does not guarantee an email is safe, and a high score is a warning, not proof. Never open suspicious attachments or links on your main computer. Use a virtual machine for testing.
