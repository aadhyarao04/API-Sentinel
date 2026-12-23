
from fastapi.testclient import TestClient

from lab_api.main import app

client = TestClient(app)


def test_default_limit():
    response = client.get("/api/items")

    assert response.status_code == 200
    assert response.json()["limit"] == 10


def test_valid_limit():
    response = client.get("/api/items?limit=50")

    assert response.status_code == 200
    assert response.json()["limit"] == 50


def test_minimum_limit():
    response = client.get("/api/items?limit=1")

    assert response.status_code == 200


def test_zero_limit_rejected():
    response = client.get("/api/items?limit=0")

    assert response.status_code == 422


def test_negative_limit_rejected():
    response = client.get("/api/items?limit=-5")

    assert response.status_code == 422


def test_limit_above_maximum_rejected():
    response = client.get("/api/items?limit=101")

    assert response.status_code == 422


def test_non_numeric_limit_rejected():
    response = client.get("/api/items?limit=abc")

    assert response.status_code == 422
