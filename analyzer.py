import re

URGENT_WORDS = [
    "urgent", "immediately", "suspended", "verify",
    "confirm", "unusual activity", "limited time",
    "act now", "your account", "will be deleted",
    "click here", "login now", "update your",
]

SUSPICIOUS_DOMAINS = [
    "suspicious", "secure-", "login-", "verify-",
    "account-", "update-", "confirm-",
]

LEGIT_BRANDS = [
    "paypal", "amazon", "apple", "google", "microsoft",
    "netflix", "facebook", "instagram", "bank",
]

def extract_links(text):
    pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
    return re.findall(pattern, text)

def check_sender(sender):
    issues = []
    sender_lower = sender.lower()
    
    # Check if brand name in sender but domain looks off
    for brand in LEGIT_BRANDS:
        if brand in sender_lower:
            domain = sender_lower.split("@")[-1] if "@" in sender_lower else ""
            if brand not in domain:
                issues.append(f"Spoofed sender — '{brand}' in name but not in domain: {domain}")
    
    # Check for suspicious domain patterns
    for sus in SUSPICIOUS_DOMAINS:
        if sus in sender_lower:
            issues.append(f"Suspicious domain pattern: '{sus}' in sender address")
    
    return issues

def check_subject(subject):
    issues = []
    subject_lower = subject.lower()
    
    for word in URGENT_WORDS:
        if word in subject_lower:
            issues.append(f"Urgency language in subject: '{word}'")
            break
    
    if subject == subject.upper() and len(subject) > 5:
        issues.append("Subject is all caps — common phishing tactic")
    
    return issues

def check_body(body):
    issues = []
    body_lower = body.lower()
    
    found_urgent = []
    for word in URGENT_WORDS:
        if word in body_lower:
            found_urgent.append(word)
    
    if found_urgent:
        issues.append(f"Urgency language in body: {', '.join(found_urgent[:3])}")
    
    links = extract_links(body)
    if links:
        issues.append(f"Found {len(links)} link(s) in body: {', '.join(links[:2])}")
    
    return issues, links

def get_verdict(issues):
    count = len(issues)
    if count == 0:
        return "safe", "✅ Looks legitimate"
    elif count <= 2:
        return "suspicious", "⚠️ Suspicious — proceed with caution"
    else:
        return "phishing", "🚨 Likely phishing — do not click anything"

def analyze_email(sender, subject, body):
    issues = []
    
    issues += check_sender(sender)
    issues += check_subject(subject)
    body_issues, links = check_body(body)
    issues += body_issues
    
    verdict, message = get_verdict(issues)
    
    return {
        "verdict": verdict,
        "message": message,
        "issues": issues,
        "links_found": links,
        "risk_score": min(len(issues) * 25, 100),
    }