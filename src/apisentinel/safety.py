from urllib.parse import urlparse


def validate_local_target(target: str) -> str:
    """Accept only loopback targets to keep the starter scanner lab-safe."""
    parsed = urlparse(target)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Target must be an absolute http:// or https:// URL.")
    host = parsed.hostname.lower()
    allowed = {"localhost", "127.0.0.1", "::1"}
    if host not in allowed:
        raise ValueError(
            "Safety restriction: this version scans localhost only "
            "(localhost, 127.0.0.1, or ::1)."
        )
    return target.rstrip("/")
