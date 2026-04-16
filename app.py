from flask import Flask, request, jsonify
from flask_cors import CORS
import pickle
import pandas as pd
import re
import tldextract
import whois
import requests
from datetime import datetime, timezone

# ---- CREATE FLASK APP ----
app = Flask(__name__)
CORS(app)

# ---- LOAD MODEL AND FEATURE COLUMNS ----
with open('phishing_model.pkl', 'rb') as f:
    model = pickle.load(f)

with open('feature_columns.pkl', 'rb') as f:
    FEATURE_COLUMNS = pickle.load(f)

print(f"Model loaded ✅ — expects {len(FEATURE_COLUMNS)} features")


# ---- FEATURE EXTRACTION ----
def extract_features(url):
    extracted = tldextract.extract(url)
    domain = extracted.domain
    subdomain = extracted.subdomain
    path = url.split('/', 3)[3] if len(url.split('/', 3)) > 3 else ''
    hostname = extracted.registered_domain

    features = {
        'length_url': len(url),
        'length_hostname': len(hostname),
        'ip': 1 if re.match(r'\d+\.\d+\.\d+\.\d+', hostname) else 0,
        'nb_dots': url.count('.'),
        'nb_hyphens': url.count('-'),
        'nb_at': url.count('@'),
        'nb_qm': url.count('?'),
        'nb_and': url.count('&'),
        'nb_or': url.count('|'),
        'nb_eq': url.count('='),
        'nb_underscore': url.count('_'),
        'nb_tilde': url.count('~'),
        'nb_percent': url.count('%'),
        'nb_slash': url.count('/'),
        'nb_star': url.count('*'),
        'nb_colon': url.count(':'),
        'nb_comma': url.count(','),
        'nb_semicolumn': url.count(';'),
        'nb_dollar': url.count('$'),
        'nb_space': url.count(' '),
        'nb_www': url.lower().count('www'),
        'nb_com': url.lower().count('.com'),
        'nb_dslash': url.count('//'),
        'http_in_path': 1 if 'http' in path.lower() else 0,
        'https_token': 1 if 'https' in domain.lower() else 0,
        'ratio_digits_url': sum(c.isdigit() for c in url) / len(url) if url else 0,
        'ratio_digits_host': sum(c.isdigit() for c in hostname) / len(hostname) if hostname else 0,
        'punycode': 1 if 'xn--' in url.lower() else 0,
        'port': 1 if re.search(r':\d{4,5}', url) else 0,
        'tld_in_path': 1 if extracted.suffix in path else 0,
        'tld_in_subdomain': 1 if extracted.suffix in subdomain else 0,
        'abnormal_subdomain': 1 if re.search(r'\d', subdomain) else 0,
        'nb_subdomains': len(subdomain.split('.')) if subdomain else 0,
        'prefix_suffix': 1 if '-' in domain else 0,
        'random_domain': 1 if len(re.findall(r'[bcdfghjklmnpqrstvwxyz]{4,}', domain.lower())) > 0 else 0,
        'shortening_service': 1 if any(s in url.lower() for s in ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly']) else 0,
        'path_extension': 1 if any(ext in path.lower() for ext in ['.exe', '.php', '.html', '.asp', '.jsp']) else 0,
        'nb_redirection': url.count('//') - 1 if url.count('//') > 1 else 0,
        'nb_external_redirection': 0,
        'length_words_raw': len(re.findall(r'[a-zA-Z]+', url)),
        'char_repeat': max([url.lower().count(c) for c in set(url.lower()) if c.isalpha()], default=0),
        'shortest_words_raw': min([len(w) for w in re.findall(r'[a-zA-Z]+', url)], default=0),
        'shortest_word_host': min([len(w) for w in re.findall(r'[a-zA-Z]+', hostname)], default=0),
        'shortest_word_path': min([len(w) for w in re.findall(r'[a-zA-Z]+', path)], default=0),
        'longest_words_raw': max([len(w) for w in re.findall(r'[a-zA-Z]+', url)], default=0),
        'longest_word_host': max([len(w) for w in re.findall(r'[a-zA-Z]+', hostname)], default=0),
        'longest_word_path': max([len(w) for w in re.findall(r'[a-zA-Z]+', path)], default=0),
        'avg_words_raw': sum([len(w) for w in re.findall(r'[a-zA-Z]+', url)]) / len(re.findall(r'[a-zA-Z]+', url)) if re.findall(r'[a-zA-Z]+', url) else 0,
        'avg_word_host': sum([len(w) for w in re.findall(r'[a-zA-Z]+', hostname)]) / len(re.findall(r'[a-zA-Z]+', hostname)) if re.findall(r'[a-zA-Z]+', hostname) else 0,
        'avg_word_path': sum([len(w) for w in re.findall(r'[a-zA-Z]+', path)]) / len(re.findall(r'[a-zA-Z]+', path)) if re.findall(r'[a-zA-Z]+', path) else 0,
        'phish_hints': sum(1 for word in ['login', 'verify', 'update', 'secure', 'account', 'banking', 'confirm', 'password', 'signin', 'payment', 'suspend', 'validate', 'urgent', 'alert', 'free', 'winner'] if word in url.lower()),
        'domain_in_brand': 0,
        'brand_in_subdomain': 0,
        'brand_in_path': 0,
        'suspecious_tld': 1 if extracted.suffix in ['zip', 'review', 'country', 'kim', 'cricket', 'science', 'work', 'party', 'gq', 'link'] else 0,
        'statistical_report': 0,
        'nb_hyperlinks': 0,
        'ratio_intHyperlinks': 0,
        'ratio_extHyperlinks': 0,
        'ratio_nullHyperlinks': 0,
        'nb_extCSS': 0,
        'ratio_intRedirection': 0,
        'ratio_extRedirection': 0,
        'ratio_intErrors': 0,
        'ratio_extErrors': 0,
        'login_form': 0,
        'external_favicon': 0,
        'links_in_tags': 0,
        'submit_email': 0,
        'ratio_intMedia': 0,
        'ratio_extMedia': 0,
        'sfh': 0,
        'iframe': 0,
        'popup_window': 0,
        'safe_anchor': 0,
        'onmouseover': 0,
        'right_clic': 0,
        'empty_title': 0,
        'domain_in_title': 0,
        'domain_with_copyright': 0,
        'whois_registered_domain': 0,
        'domain_registration_length': 0,
        'domain_age': 0,
        'web_traffic': 0,
        'dns_record': 0,
        'google_index': 0,
        'page_rank': 0,
    }
    return features


# ---- DOMAIN AGE CHECK ----
def check_domain_age(url):
    try:
        extracted = tldextract.extract(url)
        domain = extracted.registered_domain

        if not domain:
            return {'age_days': -1, 'is_new': False, 'message': 'Could not extract domain'}

        w = whois.whois(domain)
        creation_date = w.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if not creation_date:
            return {'age_days': -1, 'is_new': False, 'message': 'No registration date found'}

        if creation_date.tzinfo is not None:
            age_days = (datetime.now(timezone.utc) - creation_date).days
        else:
            age_days = (datetime.now() - creation_date).days

        is_new = age_days < 180

        return {
            'age_days': age_days,
            'is_new': is_new,
            'message': f'Domain is {age_days} days old {"⚠️ SUSPICIOUS" if is_new else "✅ OK"}'
        }

    except Exception as e:
        return {'age_days': -1, 'is_new': False, 'message': f'Could not check: {str(e)}'}


# ---- BLACKLIST CHECK ----
def check_blacklist(url):
    try:
        # ---- TRUSTED TLDs ----
        # ---- TRUSTED DOMAINS WHITELIST ----
        # These domains are always safe even if subdomains
        # appear in phishing databases
        trusted_domains = [
            'google.com', 'youtube.com', 'facebook.com',
            'microsoft.com', 'apple.com', 'amazon.com',
            'twitter.com', 'instagram.com', 'linkedin.com',
            'github.com', 'wikipedia.org', 'stackoverflow.com',
            'netflix.com', 'spotify.com', 'reddit.com'
        ]
        # Also skip localhost — it's always a local development server
        if 'localhost' in url or '127.0.0.1' in url:
            return {
            'is_blacklisted': False,
            'source': 'None',
            'message': '✅ Local development server'
        }
        extracted_check = tldextract.extract(url)
        url_domain = extracted_check.registered_domain.lower()
        if url_domain in trusted_domains:
            return {
                'is_blacklisted': False,
                'source': 'None',
                'message': '✅ Verified trusted domain'
            }

        # ---- EXTRACT DOMAIN ----
        extracted = tldextract.extract(url)
        domain = extracted.registered_domain.lower()
        full_url_lower = url.lower()

        # ---- CHECK OPENPHISH ----
        try:
            response = requests.get('https://openphish.com/feed.txt', timeout=5)
            if response.status_code == 200:
                phishing_urls = response.text.lower().split('\n')
                for phishing_url in phishing_urls:
                    # Extract domain from phishing URL for exact match
                    # Avoids false positives like "google" appearing in evil-google.com
                    phishing_extracted = tldextract.extract(phishing_url)
                    phishing_domain = phishing_extracted.registered_domain
                    if domain and phishing_domain and domain == phishing_domain:
                        return {
                            'is_blacklisted': True,
                            'source': 'OpenPhish',
                            'message': '⛔ Found in OpenPhish blacklist!'
                        }
        except:
            pass

        # ---- CHECK SUSPICIOUS TLDs ----
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq']
        for tld in suspicious_tlds:
            if tld in full_url_lower:
                return {
                    'is_blacklisted': True,
                    'source': 'Suspicious TLD Database',
                    'message': f'⛔ Uses suspicious TLD: {tld}'
                }

        # ---- CHECK SUSPICIOUS PATTERNS ----
        suspicious_keywords = [
            'paypal-', 'amazon-', 'google-', 'apple-',
            'microsoft-', 'netflix-', 'bank-', 'secure-login',
            'account-verify', 'verify-account'
        ]
        for keyword in suspicious_keywords:
            if keyword in full_url_lower:
                return {
                    'is_blacklisted': True,
                    'source': 'Pattern Database',
                    'message': f'⛔ Contains suspicious pattern: {keyword}'
                }

        return {
            'is_blacklisted': False,
            'source': 'None',
            'message': '✅ Not found in any blacklist'
        }

    except Exception as e:
        return {
            'is_blacklisted': False,
            'source': 'None',
            'message': f'Could not check: {str(e)}'
        }


# ---- HEALTH CHECK ----
@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'Server is running ✅'})


# ---- PREDICT ROUTE ----
@app.route('/predict', methods=['POST'])
def predict():
    try:
        data = request.get_json()
        url = data.get('url', '')

        if not url:
            return jsonify({'error': 'No URL provided'}), 400

        # Extract features and run ML model
        features = extract_features(url)
        features_df = pd.DataFrame([features], columns=FEATURE_COLUMNS)
        prediction = model.predict(features_df)[0]
        probability = model.predict_proba(features_df)[0]

        # Check domain age and blacklist
        domain_info = check_domain_age(url)
        blacklist_info = check_blacklist(url)

        print(f"Domain : {domain_info['message']}")
        print(f"Blacklist: {blacklist_info['message']}")

        # ---- ML PREDICTION ----
        ml_prediction = 'safe' if prediction == 1 else 'phishing'
        ml_confidence = round(float(max(probability)) * 100, 2)

        # Reduce false positives
        if (ml_prediction == 'phishing' and
            ml_confidence < 95 and
            not blacklist_info['is_blacklisted']):
            ml_prediction = 'safe'

        # ---- FINAL DECISION ----
        if blacklist_info['is_blacklisted']:
            final_prediction = 'phishing'
            final_confidence = 99.9
        elif 'Trusted TLD' in blacklist_info['message']:
            final_prediction = 'safe'
            final_confidence = ml_confidence
        elif ml_prediction == 'phishing' and domain_info['is_new']:
            final_prediction = 'phishing'
            final_confidence = ml_confidence
        else:
            final_prediction = ml_prediction
            final_confidence = ml_confidence

        result = {
            'url': url,
            'prediction': final_prediction,
            'confidence': final_confidence,
            'phishing_probability': round(float(probability[0]) * 100, 2),
            'safe_probability': round(float(probability[1]) * 100, 2),
            'domain_age_days': domain_info['age_days'],
            'domain_is_new': domain_info['is_new'],
            'domain_age_message': domain_info['message'],
            'is_blacklisted': blacklist_info['is_blacklisted'],
            'blacklist_source': blacklist_info['source'],
            'blacklist_message': blacklist_info['message']
        }

        print(f"Result: {final_prediction} ({final_confidence}%)")
        return jsonify(result)

    except Exception as e:
        print("Error:", str(e))
        return jsonify({'error': str(e)}), 500


# ---- START SERVER ----
if __name__ == '__main__':
    app.run(debug=True, port=5000)