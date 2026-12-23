
from __future__ import annotations

import httpx

from .models import Finding
from .safety import validate_local_target


SECURITY_HEADERS = {
    "content-security-policy": (
        "A non-empty Content-Security-Policy should be configured."
    ),
    "x-content-type-options": (
        "The value should be nosniff."
    ),
    "x-frame-options": (
        "The value should be DENY or SAMEORIGIN."
    ),
    "referrer-policy": (
        "Use a restrictive Referrer-Policy."
    ),
}


class APIScanner:
    """Small, deterministic scanner for the bundled practice API."""

    def __init__(self, target: str, timeout: float = 4.0):
        self.target = validate_local_target(target)
        self.timeout = timeout
        self.findings: list[Finding] = []

        self.client = httpx.Client(
            timeout=self.timeout,
            follow_redirects=False,
        )

    # --------------------------------------------------
    # HTTP REQUEST HELPERS
    # --------------------------------------------------

    def _get(
        self,
        path: str,
        token: str | None = None
    ) -> httpx.Response:

        headers = {}

        if token:
            headers["Authorization"] = f"Bearer {token}"

        return self.client.get(
            f"{self.target}{path}",
            headers=headers,
        )

    def _post(
        self,
        path: str,
        json_data: dict
    ) -> httpx.Response:

        return self.client.post(
            f"{self.target}{path}",
            json=json_data,
        )

    # --------------------------------------------------
    # CLIENT RESOURCE MANAGEMENT
    # --------------------------------------------------

    def close(self):
        """Close the reusable HTTP client."""
        self.client.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    # --------------------------------------------------
    # FINDING CREATION
    # --------------------------------------------------

    def _add(
        self,
        check_id,
        title,
        severity,
        path,
        evidence,
        recommendation,
        confidence="MEDIUM",
        impact="Potential security impact requires review.",
        cwe=None,
        references=None,
    ):
        self.findings.append(
            Finding(
                check_id=check_id,
                title=title,
                severity=severity,
                endpoint=path,
                evidence=evidence,
                recommendation=recommendation,
                confidence=confidence,
                impact=impact,
                cwe=cwe,
                references=references or [],
            )
        )

    # --------------------------------------------------
    # MAIN SCANNER
    # --------------------------------------------------

    def run(self) -> list[Finding]:
        self.findings = []

        self._check_security_headers()
        self._check_authentication()
        self._check_bola()
        self._check_input_validation()
        self._check_rate_limiting()
        self._check_error_disclosure()

        return self.findings

    # --------------------------------------------------
    # LOGIN AND TOKEN GENERATION
    # --------------------------------------------------

    def _login(self, username: str, password: str) -> str | None:
        try:
            response = self._post(
                "/auth/login",
                {
                    "username": username,
                    "password": password,
                }
            )

            if response.status_code != 200:
                return None

            data = response.json()
            return data.get("access_token")

        except (httpx.HTTPError, ValueError):
            return None

    # --------------------------------------------------
    # SECURITY HEADER CHECK
    # --------------------------------------------------

    def _check_security_headers(self):
        try:
            response = self._get("/health")
            issues = []

            csp = response.headers.get(
                "content-security-policy", ""
            ).strip()

            if not csp:
                issues.append(
                    "Content-Security-Policy is missing or empty."
                )

            content_type_options = response.headers.get(
                "x-content-type-options", ""
            ).strip().lower()

            if content_type_options != "nosniff":
                issues.append(
                    "X-Content-Type-Options is missing or invalid."
                )

            frame_options = response.headers.get(
                "x-frame-options", ""
            ).strip().upper()

            if frame_options not in ("DENY", "SAMEORIGIN"):
                issues.append(
                    "X-Frame-Options is missing or invalid."
                )

            referrer_policy = response.headers.get(
                "referrer-policy", ""
            ).strip().lower()

            allowed_referrer_policies = {
                "no-referrer",
                "same-origin",
                "strict-origin",
                "strict-origin-when-cross-origin",
            }

            if referrer_policy not in allowed_referrer_policies:
                issues.append(
                    "Referrer-Policy is missing or not in the accepted policy set."
                )

            if issues:
                self._add(
                    "HDR-001",
                    "Missing or weak security response headers",
                    "LOW",
                    "/health",
                    " ".join(issues),
                    (
                        "Configure appropriate security response headers. "
                        "Review each policy against the application's "
                        "functionality and security requirements."
                    ),
                    confidence="MEDIUM",
                    impact=(
                        "Weak or missing response headers may increase "
                        "exposure to clickjacking, MIME-sniffing, "
                        "content-injection, or referrer-information risks."
                    ),
                    references=[
                        "https://owasp.org/www-project-secure-headers/",
                        "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers",
                    ],
                )

        except httpx.HTTPError as exc:
            self._add(
                "CONN-001",
                "Endpoint could not be reached",
                "INFO",
                "/health",
                str(exc),
                "Start the local practice API and retry."
            )

    # --------------------------------------------------
    # AUTHENTICATION CHECK
    # --------------------------------------------------

    def _check_authentication(self):
        try:
            response = self._get("/api/me")

            if response.status_code == 200:
                self._add(
                    "AUTH-001",
                    "Protected endpoint accepts unauthenticated request",
                    "HIGH",
                    "/api/me",
                    f"Unauthenticated request returned HTTP {response.status_code}.",
                    "Require validated authentication before returning account-specific information.",
                    confidence="HIGH",
                    impact=(
                        "Unauthenticated users may access account-specific information "
                        "without providing valid credentials."
                    ),
                    cwe="CWE-306",
                    references=[
                        "https://cwe.mitre.org/data/definitions/306.html",
                        "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/",
                    ],
                )

            elif response.status_code not in (401, 403):
                self._add(
                    "AUTH-002",
                    "Unexpected response from authentication check",
                    "INFO",
                    "/api/me",
                    f"Received HTTP {response.status_code}.",
                    "Review the endpoint's documented unauthenticated response."
                )

        except httpx.HTTPError as exc:
            self._add(
                "AUTH-ERR",
                "Authentication check failed",
                "INFO",
                "/api/me",
                str(exc),
                "Confirm the practice API is running."
            )

    # --------------------------------------------------
    # BOLA / OBJECT LEVEL AUTHORIZATION CHECK
    # --------------------------------------------------

    def _check_bola(self):
        vulnerable_path = "/api/profiles/2"
        secure_path = "/api/secure/profiles/2"

        alice_user_id = 1
        bob_user_id = 2

        alice_token = self._login(
            "alice",
            "AliceDemo!234"
        )

        if not alice_token:
            self._add(
                "AUTHZ-ERR",
                "BOLA check could not authenticate",
                "INFO",
                "/auth/login",
                "Could not obtain an access token for Alice.",
                "Verify the local authentication endpoint and demo credentials."
            )
            return

        try:
            vulnerable_response = self._get(
                vulnerable_path,
                alice_token
            )

            if vulnerable_response.status_code == 200:
                try:
                    profile = vulnerable_response.json()
                except ValueError:
                    profile = {}

                returned_user_id = (
                    profile.get("user_id")
                    if isinstance(profile, dict)
                    else None
                )

                if returned_user_id == bob_user_id:
                    self._add(
                        check_id="AUTHZ-001",
                        title="Broken object-level authorization (BOLA)",
                        severity="HIGH",
                        path=vulnerable_path,
                        evidence=(
                            "HTTP method: GET\n"
                            f"Endpoint: {vulnerable_path}\n"
                            f"Authenticated user: Alice (ID {alice_user_id})\n"
                            f"Requested resource owner: Bob (ID {bob_user_id})\n"
                            f"HTTP response status: {vulnerable_response.status_code}\n"
                            f"Verified response user_id: {returned_user_id}\n"
                            "Result: Alice received Bob's profile data "
                            "without owning the requested resource."
                        ),
                        recommendation=(
                            "Enforce object-level authorization on every "
                            "requested resource. Verify ownership or explicit "
                            "permission before returning data. Add automated "
                            "tests for cross-user access attempts."
                        ),
                        confidence="HIGH",
                        impact=(
                            "An authenticated user may access another user's "
                            "private profile information by changing the object "
                            "identifier. The demonstrated exposure is limited "
                            "to the profile data returned by this practice API."
                        ),
                        cwe="CWE-639",
                        references=[
                            "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
                            "https://cwe.mitre.org/data/definitions/639.html",
                        ],
                    )

                else:
                    self._add(
                        "AUTHZ-INFO",
                        "BOLA response requires manual review",
                        "INFO",
                        vulnerable_path,
                        (
                            "The endpoint returned HTTP 200, but the response "
                            "did not contain the expected Bob profile identifier."
                        ),
                        "Review the response schema and verify whether sensitive data was exposed."
                    )

            secure_response = self._get(
                secure_path,
                alice_token
            )

            if secure_response.status_code == 403:
                pass

            elif secure_response.status_code == 200:
                self._add(
                    "AUTHZ-002",
                    "Secure endpoint may allow unauthorized profile access",
                    "HIGH",
                    secure_path,
                    (
                        "HTTP method: GET\n"
                        f"Endpoint: {secure_path}\n"
                        f"Authenticated user: Alice (ID {alice_user_id})\n"
                        f"Requested resource owner: Bob (ID {bob_user_id})\n"
                        f"HTTP response status: {secure_response.status_code}\n"
                        "Result: The secure comparison endpoint returned "
                        "HTTP 200 to a user who does not own the resource."
                    ),
                    "Enforce ownership or explicit permissions before returning another user's profile.",
                    confidence="HIGH",
                    impact=(
                        "An authenticated user may access another user's "
                        "profile without authorization."
                    ),
                    cwe="CWE-639",
                    references=[
                        "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
                        "https://cwe.mitre.org/data/definitions/639.html",
                    ],
                )

            else:
                self._add(
                    "AUTHZ-003",
                    "Unexpected response from secure authorization check",
                    "INFO",
                    secure_path,
                    (
                        f"Expected HTTP 403 but received "
                        f"HTTP {secure_response.status_code}."
                    ),
                    "Review the secure endpoint's authorization behavior and expected response codes."
                )

        except (httpx.HTTPError, ValueError) as exc:
            self._add(
                "AUTHZ-ERR",
                "Object access check failed",
                "INFO",
                vulnerable_path,
                str(exc),
                "Confirm that the practice API is running and returning valid responses."
            )

    # --------------------------------------------------
    # INPUT VALIDATION CHECK
    # --------------------------------------------------

    def _check_input_validation(self):
        try:
            response = self._get("/api/items?limit=-5")

            if response.status_code == 200:
                self._add(
                    "INPUT-001",
                    "Invalid numeric input was accepted",
                    "MEDIUM",
                    "/api/items?limit=-5",
                    "A negative limit value returned HTTP 200.",
                    "Validate query parameters against documented type, range, and business rules; reject invalid values with HTTP 400 or 422.",
                    confidence="HIGH",
                    impact=(
                        "Unexpected input may cause incorrect application behavior, "
                        "resource-handling problems, or business-logic errors."
                    ),
                    cwe="CWE-20",
                    references=[
                        "https://cwe.mitre.org/data/definitions/20.html",
                        "https://owasp.org/API-Security/editions/2023/en/0x11-t10/",
                    ],
                )

        except httpx.HTTPError as exc:
            self._add(
                "INPUT-ERR",
                "Input validation check failed",
                "INFO",
                "/api/items",
                str(exc),
                "Confirm the practice API is running."
            )

    # --------------------------------------------------
    # RATE LIMITING CHECK
    # --------------------------------------------------

    def _check_rate_limiting(self):
        try:
            statuses = [
                self._get("/api/search?q=sentinel").status_code
                for _ in range(10)
            ]

            if 429 not in statuses:
                self._add(
                    "RATE-001",
                    "No rate-limit response observed",
                    "MEDIUM",
                    "/api/search",
                    "10 rapid requests completed without HTTP 429.",
                    "Apply a documented rate limit appropriate to the endpoint and identity; return HTTP 429 when the limit is exceeded.",
                    confidence="MEDIUM",
                    impact=(
                        "Without effective request limits, an endpoint may be exposed "
                        "to excessive automated requests, resource exhaustion, or abuse."
                    ),
                    cwe="CWE-770",
                    references=[
                        "https://cwe.mitre.org/data/definitions/770.html",
                        "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
                    ],
                )

        except httpx.HTTPError as exc:
            self._add(
                "RATE-ERR",
                "Rate-limit check failed",
                "INFO",
                "/api/search",
                str(exc),
                "Confirm the practice API is running."
            )

    # --------------------------------------------------
    # ERROR DISCLOSURE CHECK
    # --------------------------------------------------

    def _check_error_disclosure(self):
        try:
            response = self._get("/api/debug-error")
            body = response.text.lower()

            indicators = (
                "traceback",
                'file "',
                "exception:",
                "/users/"
            )

            exposed = any(
                marker in body
                for marker in indicators
            )

            if exposed:
                self._add(
                    "ERR-001",
                    "Detailed internal error information exposed",
                    "MEDIUM",
                    "/api/debug-error",
                    "Response body contains stack-trace or internal-path indicators.",
                    "Return a generic client-facing error and keep detailed diagnostics in access-controlled server logs.",
                    confidence="MEDIUM",
                    impact=(
                        "Exposed stack traces or internal paths may reveal implementation "
                        "details that help an attacker understand the application."
                    ),
                    cwe="CWE-209",
                    references=[
                        "https://cwe.mitre.org/data/definitions/209.html",
                        "https://owasp.org/API-Security/editions/2023/en/0xa5-security-misconfiguration/",
                    ],
                )

        except httpx.HTTPError as exc:
            self._add(
                "ERR-ERR",
                "Error disclosure check failed",
                "INFO",
                "/api/debug-error",
                str(exc),
                "Confirm the practice API is running."
            )
