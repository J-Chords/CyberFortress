import pytest

from cyberfortress_app import create_app


@pytest.fixture()
def app(tmp_path):
    application = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret",
        "APP_USERNAME": "demo",
        "APP_PASSWORD": "TestPassword!",
        "APP_PASSWORD_HASH": "",
        "DATABASE": str(tmp_path / "test.db"),
        "REPORT_DIR": tmp_path / "reports",
        "LAB_TARGET": "http://127.0.0.1:5001",
    })
    yield application


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def authenticated(client):
    with client.session_transaction() as state:
        state["csrf_token"] = "token"
    response = client.post("/login", data={"username": "demo", "password": "TestPassword!", "csrf_token": "token"})
    assert response.status_code == 302
    return client


def csrf(client):
    with client.session_transaction() as state:
        return state["csrf_token"]
