
import pytest

from ml.features.url_features import extract_url_features


def test_extract_features_from_ip_url():
    result = extract_url_features("http://192.168.1.1/login")

    assert result["has_ip_address"] == 1
    assert result["has_https"] == 0
    assert result["path_length"] == 6


def test_detect_https():
    result = extract_url_features("https://www.google.com")

    assert result["has_https"] == 1


def test_detect_suspicious_tld():
    result = extract_url_features("https://example.xyz/login")

    assert result["suspicious_tld"] == 1


def test_detect_suspicious_words():
    result = extract_url_features("https://example.com/login/verify")

    assert result["suspicious_word_count"] >= 2


def test_reject_empty_url():
    with pytest.raises(ValueError):
        extract_url_features("")


def test_reject_unsupported_scheme():
    with pytest.raises(ValueError):
        extract_url_features("ftp://example.com")


def test_reject_url_without_hostname():
    with pytest.raises(ValueError):
        extract_url_features("https:///login")


def test_reject_excessively_long_url():
    url = "https://example.com/" + ("a" * 2050)

    with pytest.raises(ValueError):
        extract_url_features(url)

def test_detect_punycode():
    result = extract_url_features("https://xn--pple-43d.com/login")

    assert result["has_punycode"] == 1
    assert result["brand_lookalike_count"] >= 1


def test_detect_url_shortener():
    result = extract_url_features("https://bit.ly/example")

    assert result["has_shortener"] == 1
