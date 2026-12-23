import pytest
from apisentinel.safety import validate_local_target


@pytest.mark.parametrize("target", [
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "https://[::1]:8443",
])
def test_accepts_loopback_targets(target):
    assert validate_local_target(target).startswith(("http://", "https://"))


@pytest.mark.parametrize("target", [
    "https://example.com",
    "http://192.168.1.10:8000",
    "not-a-url",
])
def test_rejects_non_loopback_or_invalid_targets(target):
    with pytest.raises(ValueError):
        validate_local_target(target)
