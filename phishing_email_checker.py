import sys
import os
import re
import base64
import hashlib
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from urllib.parse import urlparse

import requests

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy",
}
SUSPICIOUS_TLDS = (".zip", ".mov", ".xyz", ".top", ".click", ".gq", ".tk", ".ml", ".cf", ".work", ".support")
URGENT_WORDS = [
    "verify now", "verify your account", "account suspended", "urgent", "immediately",
    "action required", "password expires", "confirm your identity", "unusual activity",
    "click here", "limited time", "final notice", "your account will be closed",
    "login to avoid", "security alert", "update your payment",
]
DANGEROUS_EXT = {
    ".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".jar", ".msi",
    ".iso", ".img", ".lnk", ".hta", ".docm", ".xlsm", ".pptm", ".html", ".htm", ".zip", ".rar",
}
URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
TIMEOUT = 10


class LinkParser(HTMLParser):
    """Collects (visible text, href) pairs from HTML emails."""

    def __init__(self):
        super().__init__()
        self.links = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append(("".join(self._text).strip(), self._href))
            self._href = None


def domain_of(addr_or_url):
    if "@" in addr_or_url and "://" not in addr_or_url:
        m = re.search(r"@([\w.\-]+)", addr_or_url)
        return m.group(1).lower() if m else ""
    host = urlparse(addr_or_url).hostname
    return (host or "").lower()


def base_domain(host):
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def check_headers(msg, findings):
    sender = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", ""))
    return_path = str(msg.get("Return-Path", ""))
    from_dom = domain_of(sender)

    if reply_to and domain_of(reply_to) and base_domain(domain_of(reply_to)) != base_domain(from_dom):
        findings.append((2, f"Reply-To domain ({domain_of(reply_to)}) differs from From domain ({from_dom})"))
    if return_path and domain_of(return_path) and base_domain(domain_of(return_path)) != base_domain(from_dom):
        findings.append((1, f"Return-Path domain ({domain_of(return_path)}) differs from From domain"))

    # Display name pretending to be an email address or a brand
    name_part = sender.split("<")[0]
    if "@" in name_part and domain_of(name_part) != from_dom:
        findings.append((3, "Display name contains a different email address than the real sender"))

    auth = " ".join(str(v) for v in msg.get_all("Authentication-Results", [])).lower()
    received_spf = str(msg.get("Received-SPF", "")).lower()
    for check in ("spf", "dkim", "dmarc"):
        if re.search(rf"{check}=(fail|softfail|none|permerror|temperror)", auth):
            findings.append((2, f"{check.upper()} check did not pass (sender may be spoofed)"))
    if "fail" in received_spf and "spf=" not in auth:
        findings.append((2, "SPF check did not pass (sender may be spoofed)"))
    if not auth and not received_spf:
        findings.append((1, "No SPF/DKIM/DMARC results found in headers"))


def get_bodies(msg):
    text, html = "", ""
    for part in msg.walk():
        ctype = part.get_content_type()
        if part.get_content_disposition() == "attachment":
            continue
        try:
            if ctype == "text/plain":
                text += part.get_content()
            elif ctype == "text/html":
                html += part.get_content()
        except Exception:
            pass
    return text, html


def check_urls(text, html, findings):
    pairs = []  # (visible_text, url)
    if html:
        lp = LinkParser()
        lp.feed(html)
        pairs.extend(lp.links)
    seen = {u for _, u in pairs}
    for u in URL_RE.findall(text + " " + html):
        if u not in seen:
            pairs.append(("", u))
            seen.add(u)

    urls = []
    for shown, url in pairs:
        if not url.lower().startswith("http"):
            continue
        urls.append(url)
        host = domain_of(url)

        # Link text shows one site but goes to another
        shown_urls = URL_RE.findall(shown) or ([shown] if re.match(r"^[\w.\-]+\.[a-z]{2,}$", shown.lower()) else [])
        for s in shown_urls:
            s_host = domain_of(s if "://" in s else "http://" + s)
            if s_host and base_domain(s_host) != base_domain(host):
                findings.append((3, f"Link text shows {s_host} but really goes to {host}"))

        if host in SHORTENERS:
            findings.append((2, f"Shortened URL hides the real destination: {url}"))
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            findings.append((3, f"Link uses a raw IP address: {url}"))
        if "@" in urlparse(url).netloc:
            findings.append((3, f"URL contains an @ sign, a common trick: {url}"))
        if "xn--" in host:
            findings.append((3, f"Punycode domain (possible lookalike characters): {host}"))
        if host.endswith(SUSPICIOUS_TLDS):
            findings.append((1, f"Suspicious top level domain: {host}"))
        if host.count(".") >= 4:
            findings.append((1, f"Too many subdomains: {host}"))
        if len(url) > 100:
            findings.append((1, f"Very long URL ({len(url)} characters): {url[:60]}..."))
        if url.lower().startswith("http://"):
            findings.append((1, f"Link is not encrypted (http): {url[:60]}"))
    return urls


def check_wording(msg, text, html, findings):
    subject = str(msg.get("Subject", ""))
    body = (subject + " " + text + " " + re.sub(r"<[^>]+>", " ", html)).lower()
    hits = [w for w in URGENT_WORDS if w in body]
    if hits:
        findings.append((min(len(hits), 3), "Urgent or pressuring wording: " + ", ".join(hits[:5])))


def vt_get(url, key):
    r = requests.get(url, headers={"x-apikey": key}, timeout=TIMEOUT)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.json()["data"]["attributes"]["last_analysis_stats"]


def check_attachments(msg, findings, vt_key):
    for part in msg.walk():
        if part.get_content_disposition() != "attachment":
            continue
        name = part.get_filename() or "unnamed"
        data = part.get_payload(decode=True) or b""
        sha256 = hashlib.sha256(data).hexdigest()
        lower = name.lower()
        ext = os.path.splitext(lower)[1]
        print(f"  Attachment: {name}  SHA-256: {sha256}")

        if ext in DANGEROUS_EXT:
            findings.append((3, f"Risky attachment type: {name}"))
        if re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|bat|js|vbs|lnk|cmd)$", lower):
            findings.append((3, f"Double extension disguises a program: {name}"))

        if vt_key:
            try:
                stats = vt_get(f"https://www.virustotal.com/api/v3/files/{sha256}", vt_key)
                if stats is None:
                    print("    VirusTotal: hash not known")
                elif stats.get("malicious", 0) > 0:
                    findings.append((5, f"VirusTotal flags attachment {name} ({stats['malicious']} engines)"))
                else:
                    print("    VirusTotal: no engines flagged it")
            except requests.RequestException as e:
                print(f"    VirusTotal error: {e}")


def check_urls_vt(urls, findings, vt_key):
    if not vt_key:
        return
    for url in urls[:10]:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        try:
            stats = vt_get(f"https://www.virustotal.com/api/v3/urls/{url_id}", vt_key)
            if stats and stats.get("malicious", 0) > 0:
                findings.append((5, f"VirusTotal flags URL {url[:60]} ({stats['malicious']} engines)"))
        except requests.RequestException:
            pass


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 phishing_email_checker.py email.eml")
        return
    path = sys.argv[1]
    try:
        with open(path, "rb") as f:
            msg = BytesParser(policy=policy.default).parse(f)
    except OSError as e:
        print(f"Could not open file: {e}")
        return

    vt_key = os.getenv("VT_KEY")
    print(f"\nAnalyzing {path}")
    print(f"From:    {msg.get('From')}")
    print(f"Subject: {msg.get('Subject')}")
    if vt_key:
        print("VirusTotal checks: ON for attachment hashes and URLs\n")
    else:
        print("VirusTotal checks: OFF (no VT_KEY set, get a free key at virustotal.com)\n")

    findings = []
    text, html = get_bodies(msg)
    check_headers(msg, findings)
    urls = check_urls(text, html, findings)
    check_wording(msg, text, html, findings)
    print(f"Links found: {len(urls)}")
    check_attachments(msg, findings, vt_key)
    check_urls_vt(urls, findings, vt_key)

    print("\nFindings\n" + "-" * 50)
    if not findings:
        print("No warning signs found.")
    for pts, note in findings:
        print(f"[+{pts}] {note}")

    score = sum(p for p, _ in findings)
    print("-" * 50)
    print(f"Risk score: {score}")
    if score >= 8:
        print("Verdict: HIGH RISK, very likely phishing. Do not click or open anything.")
    elif score >= 4:
        print("Verdict: SUSPICIOUS. Verify with the sender through another channel.")
    else:
        print("Verdict: LOW RISK, but stay careful.")


if __name__ == "__main__":
    main()
