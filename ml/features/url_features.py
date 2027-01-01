import re
import ipaddress
import math
from urllib.parse import urlparse
from collections import Counter
def normalize_domain(domain: str) -> str:
    domain = domain.lower()

    # Decode Punycode into Unicode when possible
    try:
        domain = domain.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeEncodeError):
        pass

    # Common Unicode characters that imitate Latin letters
    confusables = {
        "а": "a",  # Cyrillic
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "і": "i",
        "α": "a",  # Greek
        "ο": "o",
        "ρ": "p"
    }

    for character, replacement in confusables.items():
        domain = domain.replace(character, replacement)

    # Replace common digit lookalikes
    replacements = {
        "1": "l",
        "0": "o",
        "3": "e",
        "5": "s",
        "7": "t"
    }

    for number, letter in replacements.items():
        domain = domain.replace(number, letter)

    return domain


def is_ip_address(domain: str) -> bool:
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False


def extract_url_features(url: str) -> dict:
    """
    Extract useful features from a URL
    for phishing detection.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string")

    url = url.strip()
    if len(url) > 2048:
     raise ValueError("URL exceeds the maximum allowed length of 2048 characters.")

    try:
        parsed_url = urlparse(url)

        if parsed_url.scheme.lower() not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS URLs are supported.")

        hostname = parsed_url.hostname

        if not hostname:
            raise ValueError("URL must contain a valid hostname.")

        # Validate port format if one is provided
        parsed_url.port

        # Validate hostname syntax
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError("Invalid hostname format.")

        try:
            ipaddress.ip_address(ascii_hostname)
        except ValueError:
            labels = ascii_hostname.rstrip(".").split(".")

            if (
                len(ascii_hostname) > 253
                or any(
                    not label
                    or len(label) > 63
                    or not re.fullmatch(
                        r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?",
                        label
                    )
                    for label in labels
                )
            ):
                raise ValueError("Invalid hostname format.")

    except ValueError as error:
        raise ValueError(str(error))

    domain = (parsed_url.hostname or "").lower()
    known_brands = [
        "google", "paypal", "amazon",
        "microsoft", "apple", "facebook",
        "instagram", "netflix", "sbi"
    ]

    normalized_domain = normalize_domain(domain)

    brand_lookalike_count = sum(
        1
        for brand in known_brands
        if brand in normalized_domain and brand not in domain
    )
    path = parsed_url.path.lower()
    is_ip = is_ip_address(domain)
    tld = domain.rsplit(".", 1)[-1] if "." in domain else ""

    features = {
        "url_length": len(url),
        "url_entropy": round(
            -sum(
                (count / len(url)) * math.log2(count / len(url))
                for count in Counter(url).values()
            ),
            3
        ),
        "domain_length": len(domain),
        "subdomain_count": 0 if is_ip or re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", domain) else max(0, len(domain.split(".")) - 2),
        "path_length": len(path),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "has_at_symbol": int("@" in parsed_url.netloc),
        "at_count": parsed_url.netloc.count("@"),
        "encoded_char_count": len(re.findall(r"%[0-9a-fA-F]{2}", url)),
        "has_punycode": int("xn--" in domain),
        "suspicious_tld": int(tld in {
            "tk", "ml", "ga", "cf", "gq", "top", "xyz"
        }),
        "question_mark_count": url.count("?"),
        "equal_count": url.count("="),
        "digit_count": sum(char.isdigit() for char in url),
        "has_ip_address": int(is_ip_address(domain)),
        "has_https": int(parsed_url.scheme.lower() == "https"),
        "has_shortener": int(
    any(
        domain == shortener or domain.endswith("." + shortener)
        for shortener in [
            "bit.ly", "tinyurl.com", "t.co",
            "goo.gl", "is.gd", "buff.ly",
            "ow.ly", "rebrand.ly"
        ]
    )
),
        "brand_lookalike_count": brand_lookalike_count,
        "suspicious_word_count": len(
    re.findall(
        r"(?<![a-z0-9])(login|verify|update|secure|account|bank|password|signin)(?![a-z0-9])",
        url.lower()
    )
)
    }

    return features