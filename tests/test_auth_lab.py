
from fastapi.testclient import TestClient
from lab_api.main import app

client = TestClient(app)


def get_token(username, password):

    response = client.post(
        "/auth/login",
        json={
            "username": username,
            "password": password
        }
    )

    assert response.status_code == 200

    return response.json()["access_token"]


def test_valid_login():

    token = get_token("alice", "AliceDemo!234")

    assert len(token) > 20


def test_invalid_password():

    response = client.post(
        "/auth/login",
        json={
            "username": "alice",
            "password": "wrong-password"
        }
    )

    assert response.status_code == 401


def test_authentication_required():

    response = client.get("/api/me")

    assert response.status_code == 401


def test_user_can_access_own_profile():

    token = get_token("alice", "AliceDemo!234")

    response = client.get(
        "/api/secure/profiles/1",
        headers={"Authorization": f"Bearer {token}"}
    )

    assert response.status_code == 200


def test_user_cannot_access_another_users_profile():

    token = get_token("alice", "AliceDemo!234")

    response = client.get(
        "/api/secure/profiles/2",
        headers={"Authorization": f"Bearer {token}"}
    )

    assert response.status_code == 403


def test_vulnerable_route_demonstrates_bola():

    token = get_token("alice", "AliceDemo!234")

    response = client.get(
        "/api/profiles/2",
        headers={"Authorization": f"Bearer {token}"}
    )

    assert response.status_code == 200

    assert response.json()["name"] == "Bob"
