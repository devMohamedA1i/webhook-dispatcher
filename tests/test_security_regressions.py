import pytest

from py_webhook_dispatcher.core import _validate_target_url, sign_payload, verify_signature


def test_rejects_bad_urls_empty_secret_and_bool_timestamp():
    with pytest.raises(ValueError):
        _validate_target_url("file:///etc/passwd")
    with pytest.raises(ValueError):
        _validate_target_url("https://user:pass@example.com/hook")
    with pytest.raises(ValueError):
        sign_payload("", b"{}", 1000)
    _, sig = sign_payload("sec", b"{}", 1)
    assert verify_signature("sec", b"{}", True, sig, now=1) is False
    assert verify_signature("sec", b"{}", 1, sig, now=float("nan")) is False
