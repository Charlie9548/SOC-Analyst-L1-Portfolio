#!/usr/bin/env python3
"""eml_triage.py - safe first-pass triage of a suspicious .eml file.
It only READS the file. It never opens links or runs attachments.
Usage: python3 eml_triage.py sample.eml
"""
import sys, re, hashlib, email
from email import policy

def main(path):
    with open(path, 'rb') as f:
        m = email.message_from_binary_file(f, policy=policy.default)

    print("=== 1. SENDER CHECK ===")
    for h in ("From", "Reply-To", "Return-Path", "Subject", "Date", "Message-ID", "X-Sender-IP"):
        print(f"{h}: {m.get(h)}")
    frm = str(m.get("From", ""))
    if any(ord(c) > 127 for c in frm):
        print("[!] Non-ASCII characters in From (possible homoglyph/lookalike)")

    print("\n=== 2. AUTHENTICATION ===")
    print("Authentication-Results:", re.sub(r"\s+", " ", str(m.get("Authentication-Results", "not found"))))
    print("Received-SPF:", re.sub(r"\s+", " ", str(m.get("Received-SPF", "not found")))[:200])

    print("\n=== 3. RECEIVED HOPS (bottom = first hop) ===")
    for r in reversed(m.get_all("Received", [])):
        print("-", re.sub(r"\s+", " ", str(r))[:160])

    print("\n=== 4. URLs IN BODY (defanged) ===")
    urls = set()
    for part in m.walk():
        if part.get_content_type() in ("text/plain", "text/html"):
            urls |= set(re.findall(r'https?://[^\s"\'<>]+', part.get_content()))
    for u in sorted(urls):
        print(u.replace("http", "hxxp").replace(".", "[.]")[:160])

    print("\n=== 5. ATTACHMENTS ===")
    found = False
    for part in m.walk():
        fn = part.get_filename()
        if fn:
            found = True
            data = part.get_payload(decode=True) or b""
            print(f"{fn} | {part.get_content_type()} | {len(data)} bytes | SHA256 {hashlib.sha256(data).hexdigest()}")
    if not found:
        print("No attachments")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
