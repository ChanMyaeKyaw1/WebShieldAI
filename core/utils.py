import urllib.parse

def extract_url_features(url):
    """
    Converts a URL string into a list of numerical features for the AI model.
    1 means suspicious/malicious, 0 means normal.
    """
    features = {}

    # Feature 1: URL Length (Phishing URLs are often unnaturally long)
    features['url_length'] = len(url)

    # Feature 2: Number of dots (e.g., login.google.com.attacker.com has many dots)
    features['qty_dot'] = url.count('.')

    # Feature 3: Number of hyphens (Phishing sites love hyphens like 'secure-login-bank')
    features['qty_hyphen'] = url.count('-')

    # Feature 4: Presence of '@' symbol (Used to confuse browser credentials)
    features['has_at'] = 1 if '@' in url else 0

    # Feature 5: Is an IP address instead of a domain name?
    parsed_url = urllib.parse.urlparse(url)
    domain = parsed_url.netloc
    # Simple check if domain contains only numbers and dots
    is_ip = 1 if domain.replace('.', '').isdigit() else 0
    features['is_ip'] = is_ip

    # Return the features as a flat list of numbers that scikit-learn expects
    return [
        features['url_length'],
        features['qty_dot'],
        features['qty_hyphen'],
        features['has_at'],
        features['is_ip']
    ]
