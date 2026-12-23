
from fastapi.testclient import TestClient
from lab_api.main import app

client = TestClient(app)


def test_search_allows_requests_within_limit():
    response = client.get("/api/search")

    assert response.status_code == 200


def test_search_returns_429_after_limit():
    # Make requests until the rate limit is exceeded.
    responses = [
        client.get("/api/search")
        for _ in range(7)
    ]

    status_codes = [response.status_code for response in responses]

    assert 429 in status_codes
