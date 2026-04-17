from app.core.redaction import redact_text


def test_redaction_masks_bearer():
    assert "[REDACTED]" in redact_text("Bearer abcdef123456")
