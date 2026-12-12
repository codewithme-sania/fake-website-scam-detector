
from urllib.parse import urlparse
import ipaddress

SUSPICIOUS_WORDS = [
    "login", "verify", "account", "update",
    "secure", "banking", "signin", "password",
    "confirm", "wallet"
]

FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "dot_count",
    "hyphen_count",
    "at_count",
    "question_count",
    "equal_count",
    "digit_count",
    "has_https",
    "has_ip",
    "suspicious_word_count",
    "subdomain_count"
]


def extract_features(url):

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""

    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    suspicious_count = sum(
        word in url.lower()
        for word in SUSPICIOUS_WORDS
    )

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "at_count": url.count("@"),
        "question_count": url.count("?"),
        "equal_count": url.count("="),
        "digit_count": sum(char.isdigit() for char in url),
        "has_https": int(parsed.scheme == "https"),
        "has_ip": has_ip,
        "suspicious_word_count": suspicious_count,
        "subdomain_count": max(0, len(hostname.split(".")) - 2)
    }

    return features
