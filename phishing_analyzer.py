import re

"""
Project 3: Phishing Awareness Analysis
DecodeLabs - Cyber Security Internship

Goal: Analyze sample emails/messages to identify phishing attempts,
detect suspicious links/keywords, list red flags, and explain why
the message is unsafe.
"""

# ---- Known red-flag indicators ----

URGENCY_WORDS = [
    "urgent", "immediately", "act now", "verify your account",
    "account locked", "suspended", "expire", "limited time",
    "final notice", "confirm your identity", "click here",
    "unusual activity", "unauthorized access"
]

AUTHORITY_WORDS = [
    "ceo", "director", "hr department", "it support", "bank",
    "government", "law enforcement", "strictly confidential"
]

SENSITIVE_INFO_REQUESTS = [
    "password", "otp", "one-time code", "pin", "credit card",
    "cvv", "social security", "bank account", "wire transfer",
    "login credentials"
]

SUSPICIOUS_LINK_PATTERNS = [
    r"bit\.ly", r"tinyurl", r"[a-z0-9-]+-secure-login",
    r"[a-z0-9-]+-verify", r"\d+\.\d+\.\d+\.\d+",  # raw IP address links
    r"[a-z]+0[a-z]+\.com",  # e.g. amaz0n.com (letter->number substitution)
]


def find_matches(text, word_list):
    found = []
    lower_text = text.lower()
    for word in word_list:
        if word in lower_text:
            found.append(word)
    return found


def find_suspicious_links(text):
    found = []
    for pattern in SUSPICIOUS_LINK_PATTERNS:
        matches = re.findall(pattern, text, re.IGNORECASE)
        found.extend(matches)
    return found


def check_sender_mismatch(display_name, email_address):
    """
    Basic check: does the display name suggest a trusted brand/person,
    but the email domain look unrelated or suspicious?
    """
    trusted_hint_words = ["support", "admin", "security", "hr", "ceo", "bank", "microsoft", "google", "paypal"]
    display_lower = display_name.lower()
    email_lower = email_address.lower()

    hint_found = any(word in display_lower for word in trusted_hint_words)

    free_domains = ["gmail.com", "yahoo.com", "outlook.com", "hotmail.com"]
    suspicious_domain = any(domain in email_lower for domain in free_domains)

    return hint_found and suspicious_domain


def analyze_email(display_name, sender_email, subject, body):
    print("=" * 60)
    print(" PHISHING TRIAGE REPORT")
    print("=" * 60)

    print(f"\nFrom       : {display_name} <{sender_email}>")
    print(f"Subject    : {subject}")

    red_flags = []

    # 1. Sender/display name mismatch
    if check_sender_mismatch(display_name, sender_email):
        red_flags.append(
            f"Sender-Domain Mismatch: Display name '{display_name}' impersonates "
            f"a trusted source, but the email is from a free/public domain "
            f"({sender_email}). Legitimate organizations use their own domain."
        )

    # 2. Urgency / pressure tactics
    urgency_hits = find_matches(subject + " " + body, URGENCY_WORDS)
    if urgency_hits:
        red_flags.append(
            f"Urgency Tactics Detected: Words like {urgency_hits} are used to "
            f"pressure quick action and bypass careful judgement."
        )

    # 3. Authority impersonation
    authority_hits = find_matches(subject + " " + body, AUTHORITY_WORDS)
    if authority_hits:
        red_flags.append(
            f"Authority Impersonation: References to {authority_hits} suggest "
            f"the message is trying to invoke authority to demand compliance."
        )

    # 4. Requests for sensitive information
    sensitive_hits = find_matches(body, SENSITIVE_INFO_REQUESTS)
    if sensitive_hits:
        red_flags.append(
            f"Sensitive Information Request: The message asks about {sensitive_hits}. "
            f"Legitimate services never ask for these details over email."
        )

    # 5. Suspicious links
    link_hits = find_suspicious_links(body)
    if link_hits:
        red_flags.append(
            f"Suspicious Links Found: {link_hits} — these resemble lookalike "
            f"domains, shortened URLs, or IP-based links commonly used to hide "
            f"malicious destinations."
        )

    # ---- Print Results ----
    print("\n----- RED FLAGS IDENTIFIED -----")
    if red_flags:
        for i, flag in enumerate(red_flags, 1):
            print(f"{i}. {flag}")
    else:
        print("No red flags detected in this message.")

    # ---- Verdict ----
    print("\n----- VERDICT -----")
    score = len(red_flags)
    if score == 0:
        verdict = "SAFE ✅ - Close (no action needed)"
    elif score <= 2:
        verdict = "SUSPICIOUS ⚠ - Warn User (verify through a separate channel)"
    else:
        verdict = "MALICIOUS ❌ - Block & Escalate (report to security team)"

    print(f"Risk Score : {score} red flag(s)")
    print(f"Decision   : {verdict}")
    print("=" * 60)


def main():
    print("Enter the details of the email/message you want to analyze.\n")

    display_name = input("Sender Display Name (e.g., 'Microsoft Support'): ")
    sender_email = input("Sender Email Address (e.g., support@gmail.com): ")
    subject = input("Subject Line: ")
    print("Paste the email body (press Enter twice when done):")

    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)
    body = " ".join(lines)

    print()
    analyze_email(display_name, sender_email, subject, body)


if __name__ == "__main__":
    main()
