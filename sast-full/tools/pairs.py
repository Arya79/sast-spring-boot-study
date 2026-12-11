"""The 12 planted vulnerability pairs: id, name, CWE and OWASP Top 10:2025 category."""
PAIRS = [
    ("01", "SQL injection", "CWE-89", "A05 Injection"),
    ("02", "OS command injection", "CWE-78", "A05 Injection"),
    ("03", "Path traversal", "CWE-22", "A01 Broken Access Control"),
    ("04", "Server-side request forgery", "CWE-918", "A01 Broken Access Control"),
    ("05", "Reflected cross-site scripting", "CWE-79", "A05 Injection"),
    ("06", "Open redirect", "CWE-601", "A01 Broken Access Control"),
    ("07", "Weak password hash (MD5)", "CWE-328", "A04 Cryptographic Failures"),
    ("08", "Broken cipher (DES/ECB)", "CWE-327", "A04 Cryptographic Failures"),
    ("09", "Predictable random token", "CWE-330", "A04 Cryptographic Failures"),
    ("10", "Hard-coded credentials", "CWE-798", "A07 Authentication Failures"),
    ("11", "Insecure deserialisation", "CWE-502", "A08 Software or Data Integrity Failures"),
    ("12", "XML external entity", "CWE-611", "A02 Security Misconfiguration"),
]
