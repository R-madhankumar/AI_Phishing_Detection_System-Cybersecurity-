import requests

test_urls = [
    "http://paypal-verify-login.suspicious-site.com/secure/update",
    "http://amazon-account-suspended.tk/verify",
    "https://www.google.com",
    "https://www.github.com",
    "https://startup.jobs/",      # ← ADD THIS
]

print("=" * 65)
print("    PHISHING DETECTOR — 3 LAYER PROTECTION")
print("=" * 65)

for url in test_urls:
    response = requests.post(
        "http://localhost:5000/predict",
        json={"url": url}
    )
    result = response.json()

    icon = "🚨" if result['prediction'] == 'phishing' else "✅"
    print(f"\n{icon} URL       : {url[:50]}...")
    print(f"   Result    : {result['prediction'].upper()} ({result['confidence']}%)")
    print(f"   ML Model  : {'🚨 Suspicious' if result['phishing_probability'] > 50 else '✅ Clean'}")
    print(f"   Domain    : {result.get('domain_age_message', 'N/A')}")
    print(f"   Blacklist : {result.get('blacklist_message', 'N/A')}")
    print("-" * 65)