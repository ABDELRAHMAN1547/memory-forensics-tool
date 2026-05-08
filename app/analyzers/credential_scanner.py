import re


class CredentialScanner:

    PATTERNS = {
        'password': r'password\\s*[:=]\\s*\\S+',
        'token': r'token\\s*[:=]\\s*\\S+',
        'apikey': r'api[_-]?key\\s*[:=]\\s*\\S+'
    }

    def scan_memory_text(self, content):
        findings = {}

        for key, pattern in self.PATTERNS.items():
            matches = re.findall(pattern, content, re.IGNORECASE)
            findings[key] = matches

        return findings