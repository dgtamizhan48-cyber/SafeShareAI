import re

PATTERNS = [
    ("Email address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("Phone number", re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)")),
    ("Aadhaar-like number", re.compile(r"(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)")),
    ("PAN-like number", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b", re.I)),
    ("Credit/debit card-like number", re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")),
]
SENSITIVE_WORDS = ["password", "api key", "secret key", "otp", "bank account"]

def scan_text(text):
    findings = []
    occupied = []
    for label, pattern in PATTERNS:
        for match in pattern.finditer(text):
            # Avoid duplicate detections over the same span.
            if any(match.start() < end and match.end() > start for start, end in occupied):
                continue
            occupied.append((match.start(), match.end()))
            findings.append({"type": label, "value": match.group(), "start": match.start(), "end": match.end()})
    lower = text.lower()
    for word in SENSITIVE_WORDS:
        start = 0
        while True:
            idx = lower.find(word, start)
            if idx < 0:
                break
            findings.append({"type": "Sensitive keyword", "value": text[idx:idx+len(word)], "start": idx, "end": idx+len(word)})
            start = idx + len(word)
    findings.sort(key=lambda x: x["start"])
    return findings

def mask_text(text, findings):
    for item in sorted(findings, key=lambda x: x["start"], reverse=True):
        replacement = "[REDACTED]"
        text = text[:item["start"]] + replacement + text[item["end"]:]
    return text

SCAM_KEYWORDS = [
    "account blocked",
    "account suspended",
    "verify your account",
    "urgent action",
    "claim your prize",
    "you won",
    "free gift",
    "click this link",
    "send otp",
    "share otp",
    "bank details",
    "update kyc",
    "limited time offer",
    "lottery winner",
    "investment guaranteed",
    "send money",
    "password expired",
]

def detect_scam(text):
    message = text.lower()
    matched = []

    for keyword in SCAM_KEYWORDS:
        if keyword in message:
            matched.append(keyword)

    url_pattern = r"https?://\S+|www\.\S+"
    links = re.findall(url_pattern, message)

    if matched or links:
        if len(matched) >= 2 or ("otp" in message and links):
            status = "Likely Scam"
        else:
            status = "Suspicious"
    else:
        status = "No obvious scam indicators"

    return {
        "status": status,
        "matched_keywords": matched,
        "links_found": links,
        "warning": "This is a rule-based screening result, not proof that a message is real or fake."
    }
