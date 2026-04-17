from app.core.url_normalizer import normalize_url


def test_normalize_url_removes_default_port():
    assert normalize_url("https://Example.com:443/test/") == "https://example.com/test"
