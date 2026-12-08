
import re
from urllib.parse import urlparse

def analyze_urls(email_text):

    # Extract URLs from email text
    url_pattern = r'https?://[^\s<>"]+'
    urls = re.findall(url_pattern, email_text)

    results = []

    for url in urls:

        parsed_url = urlparse(url)
        domain = parsed_url.netloc

        suspicious_reasons = []

        # Check for IP address in URL
        if re.match(r'^\d{1,3}(\.\d{1,3}){3}(:\d+)?$', domain):
            suspicious_reasons.append("Uses an IP address instead of a domain")

        # Check for shortened URLs
        if any(short in domain.lower() for short in
               ["bit.ly", "tinyurl.com", "t.co", "is.gd"]):
            suspicious_reasons.append("Shortened URL")

        # Check for suspicious words in URL
        suspicious_words = [
            "login", "verify", "password",
            "bank", "account", "secure"
        ]

        if any(word in url.lower() for word in suspicious_words):
            suspicious_reasons.append("Contains suspicious keywords")

        # Check for unusual @ symbol
        if "@" in url:
            suspicious_reasons.append("Contains @ symbol")

        results.append({
            "url": url,
            "domain": domain,
            "suspicious": len(suspicious_reasons) > 0,
            "reasons": suspicious_reasons
        })

    return results
