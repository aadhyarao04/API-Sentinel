
import pytest

from apisentinel.scanner import APIScanner


# --------------------------------------------------
# MOCK HTTP RESPONSE
# --------------------------------------------------

class FakeResponse:
    def __init__(
        self,
        status_code=200,
        json_data=None,
        headers=None,
        text=""
    ):
        self.status_code = status_code
        self.json_data = json_data or {}
        self.headers = headers or {}
        self.text = text

    def json(self):
        return self.json_data


# --------------------------------------------------
# TEST 1: BOLA DETECTION
# --------------------------------------------------

def test_scanner_detects_bola(monkeypatch):
    scanner = APIScanner("http://127.0.0.1:8000")

    monkeypatch.setattr(
        scanner,
        "_post",
        lambda path, json_data: FakeResponse(
            status_code=200,
            json_data={"access_token": "fake-alice-token"}
        )
    )

    def fake_get(path, token=None):
        if path == "/api/profiles/2":
            return FakeResponse(
                status_code=200,
                json_data={
                    "user_id": 2,
                    "username": "bob"
                }
            )

        if path == "/api/secure/profiles/2":
            return FakeResponse(status_code=403)

        return FakeResponse(status_code=404)

    monkeypatch.setattr(scanner, "_get", fake_get)

    scanner._check_bola()

    finding_ids = [
        finding.check_id for finding in scanner.findings
    ]

    assert "AUTHZ-001" in finding_ids


# --------------------------------------------------
# TEST 2: SECURE AUTHORIZATION
# --------------------------------------------------

def test_scanner_does_not_report_bola_when_access_is_denied(
    monkeypatch
):
    scanner = APIScanner("http://127.0.0.1:8000")

    monkeypatch.setattr(
        scanner,
        "_post",
        lambda path, json_data: FakeResponse(
            status_code=200,
            json_data={"access_token": "fake-alice-token"}
        )
    )

    def fake_get(path, token=None):
        return FakeResponse(status_code=403)

    monkeypatch.setattr(scanner, "_get", fake_get)

    scanner._check_bola()

    finding_ids = [
        finding.check_id for finding in scanner.findings
    ]

    assert "AUTHZ-001" not in finding_ids
    assert "AUTHZ-002" not in finding_ids


# --------------------------------------------------
# TEST 3: SECURITY HEADER DETECTION
# --------------------------------------------------

def test_scanner_detects_missing_security_headers(monkeypatch):
    scanner = APIScanner("http://127.0.0.1:8000")

    monkeypatch.setattr(
        scanner,
        "_get",
        lambda path, token=None: FakeResponse(
            status_code=200,
            headers={}
        )
    )

    scanner._check_security_headers()

    finding_ids = [
        finding.check_id for finding in scanner.findings
    ]

    assert "HDR-001" in finding_ids


# --------------------------------------------------
# TEST 4: AUTHENTICATION DETECTION
# --------------------------------------------------

def test_scanner_detects_unauthenticated_access(monkeypatch):
    scanner = APIScanner("http://127.0.0.1:8000")

    monkeypatch.setattr(
        scanner,
        "_get",
        lambda path, token=None: FakeResponse(
            status_code=200
        )
    )

    scanner._check_authentication()

    finding_ids = [
        finding.check_id for finding in scanner.findings
    ]

    assert "AUTH-001" in finding_ids


# --------------------------------------------------
# TEST 5: INPUT VALIDATION DETECTION
# --------------------------------------------------

def test_scanner_detects_invalid_input_acceptance(monkeypatch):
    scanner = APIScanner("http://127.0.0.1:8000")

    monkeypatch.setattr(
        scanner,
        "_get",
        lambda path, token=None: FakeResponse(
            status_code=200
        )
    )

    scanner._check_input_validation()

    finding_ids = [
        finding.check_id for finding in scanner.findings
    ]

    assert "INPUT-001" in finding_ids


# --------------------------------------------------
# TEST 6: RATE LIMITING DETECTION
# --------------------------------------------------

def test_scanner_detects_missing_rate_limit(monkeypatch):
    scanner = APIScanner("http://127.0.0.1:8000")

    monkeypatch.setattr(
        scanner,
        "_get",
        lambda path, token=None: FakeResponse(
            status_code=200
        )
    )

    scanner._check_rate_limiting()

    finding_ids = [
        finding.check_id for finding in scanner.findings
    ]

    assert "RATE-001" in finding_ids


# --------------------------------------------------
# TEST 7: ERROR DISCLOSURE DETECTION
# --------------------------------------------------

def test_scanner_detects_detailed_error_disclosure(monkeypatch):
    scanner = APIScanner("http://127.0.0.1:8000")

    monkeypatch.setattr(
        scanner,
        "_get",
        lambda path, token=None: FakeResponse(
            status_code=500,
            text='Traceback (most recent call last): File "app.py"'
        )
    )

    scanner._check_error_disclosure()

    finding_ids = [
        finding.check_id for finding in scanner.findings
    ]

    assert "ERR-001" in finding_ids


# --------------------------------------------------
# TEST 8: LOCAL TARGET SAFETY
# --------------------------------------------------

def test_scanner_rejects_external_target():
    with pytest.raises(ValueError):
        APIScanner("https://example.com")


# --------------------------------------------------
# TEST 9: BOLA EVIDENCE VERIFICATION
# --------------------------------------------------

def test_bola_finding_contains_detailed_evidence(monkeypatch):
    scanner = APIScanner("http://127.0.0.1:8000")

    # Simulate successful Alice login.
    monkeypatch.setattr(
        scanner,
        "_post",
        lambda path, json_data: FakeResponse(
            status_code=200,
            json_data={"access_token": "fake-alice-token"}
        )
    )

    # Simulate Alice accessing Bob's profile.
    def fake_get(path, token=None):
        if path == "/api/profiles/2":
            return FakeResponse(
                status_code=200,
                json_data={
                    "user_id": 2,
                    "username": "bob"
                }
            )

        if path == "/api/secure/profiles/2":
            return FakeResponse(status_code=403)

        return FakeResponse(status_code=404)

    monkeypatch.setattr(scanner, "_get", fake_get)

    scanner._check_bola()

    # Retrieve the BOLA finding.
    bola_findings = [
        finding
        for finding in scanner.findings
        if finding.check_id == "AUTHZ-001"
    ]

    assert len(bola_findings) == 1

    finding = bola_findings[0]
    evidence = finding.evidence

    # Verify that the evidence explains the security issue.
    assert "HTTP method: GET" in evidence
    assert "Endpoint: /api/profiles/2" in evidence
    assert "Authenticated user: Alice (ID 1)" in evidence
    assert "Requested resource owner: Bob (ID 2)" in evidence
    assert "HTTP response status: 200" in evidence
    assert "Verified response user_id: 2" in evidence
