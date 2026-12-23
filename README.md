# API Sentinel

API Sentinel is a Python-based, localhost-only API security assessment toolkit with a deliberately vulnerable FastAPI practice target.

> **Safety:** The starter version only accepts `localhost`, `127.0.0.1`, or `::1`. The practice API is intentionally insecure. Do not expose it to the internet or use the scanner against systems without explicit written permission.

## Checks included

- Missing security response headers
- Unauthenticated access to a configured protected endpoint
- Possible broken object-level authorization (BOLA) on a demo profile endpoint
- Negative numeric input acceptance
- Lack of an HTTP 429 response during a small rate-limit test
- Stack-trace/internal-path disclosure

These are lightweight indicators, not proof that an entire API is secure or insecure. Findings must be manually validated.

## Requirements

- Python 3.10+
- VS Code recommended

## Setup (Windows PowerShell)

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

If PowerShell blocks activation, run this once in the current terminal:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

## Run the vulnerable practice API

Open Terminal 1:
```powershell
uvicorn lab_api.main:app --reload --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/docs` to inspect the local practice API.

## Run API Sentinel

Open Terminal 2 in the project root:
```powershell
apisentinel --target http://127.0.0.1:8000
```

Reports are written to `reports/` in JSON and Markdown formats.

Alternative:
```powershell
python -m apisentinel.cli --target http://127.0.0.1:8000
```

## Run tests

```powershell
pytest -v
```

## Current limitations

This is an educational starter implementation. It checks only the explicitly configured practice endpoints and simple response indicators. It is not a general-purpose penetration-testing product, does not authenticate as multiple users yet, and does not establish exploitability from a single response.

## Planned engineering improvements

1. Add configurable endpoint definitions and expected status codes.
2. Add two test identities and authenticated cross-user authorization tests.
3. Add safer rate-limit measurement with configurable request count and delay.
4. Add HTML report output and CVSS-informed severity rationale.
5. Add unit/integration tests for each check.
6. Add a secured version of the practice API and compare before/after results.
7. Add CI with GitHub Actions and code quality checks.

## Responsible use

Only assess applications you own or have explicit permission to test. Keep the bundled lab bound to loopback. Do not add arbitrary public-target scanning without a deliberate authorization and safety design.
