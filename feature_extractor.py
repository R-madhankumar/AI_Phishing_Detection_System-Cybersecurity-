import re
import tldextract
import whois
from datetime import datetime

def extract_features(url):
    features = {}

    # ---- FEATURE 1: Does URL have an IP address instead of domain name? ----
    # Phishers often use raw IPs to hide. Regex checks for IP pattern.
    ip_pattern = re.compile(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
    features['has_ip'] = 1 if ip_pattern.search(url) else 0

    # ---- FEATURE 2: URL Length ----
    # Phishing URLs are usually very long to confuse users
    features['url_length'] = len(url)

    # ---- FEATURE 3: Does URL have @ symbol? ----
    # Browser ignores everything before @, so attackers hide real URL after it
    # Example: http://fake.com@real-phishing-site.com
    features['has_at_symbol'] = 1 if '@' in url else 0

    # ---- FEATURE 4: How many dots in URL? ----
    # Many subdomains = suspicious (paypal.login.verify.evil.com)
    features['dot_count'] = url.count('.')

    # ---- FEATURE 5: Has HTTPS? ----
    features['has_https'] = 1 if url.startswith('https') else 0

    # ---- FEATURE 6: Has hyphen in domain? ----
    # Legit sites rarely use hyphens. Phishers use: pay-pal-login.com
    extracted = tldextract.extract(url)
    features['has_hyphen'] = 1 if '-' in extracted.domain else 0

    # ---- FEATURE 7: Domain length ----
    features['domain_length'] = len(extracted.domain)

    # ---- FEATURE 8: Suspicious words in URL ----
    suspicious_words = ['login', 'verify', 'update', 'secure', 'account', 'banking', 'confirm']
    features['has_suspicious_word'] = 1 if any(word in url.lower() for word in suspicious_words) else 0

    # ---- FEATURE 9: Count of special characters ----
    features['special_char_count'] = len(re.findall(r'[!$%^&*()_+|~=`{}\[\]:";<>?,\/]', url))

    # ---- FEATURE 10: Domain age (older = more trustworthy) ----
    try:
        domain_info = whois.whois(extracted.registered_domain)
        creation_date = domain_info.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        age_days = (datetime.now() - creation_date).days
        features['domain_age_days'] = age_days
    except:
        features['domain_age_days'] = -1  # Unknown = suspicious

    return features


# Test it:
if __name__ == "__main__":
    test_url = "http://paypa1-login.verify-account.com/secure/update"
    result = extract_features(test_url)
    print(result)