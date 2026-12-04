from cyberfortress_lab import create_lab


PAYLOAD = "<script>alert(1)</script>"


def test_vulnerable_mode_training_behaviour():
    lab = create_lab("vulnerable", testing=True)
    client = lab.test_client()
    search = client.get("/search", query_string={"q": PAYLOAD})
    assert PAYLOAD.encode() in search.data
    login = client.post("/login", data={"username": "admin", "password": "admin123"})
    assert b"Login SUCCESS" in login.data
    users = client.get("/api/users")
    assert users.status_code == 200 and users.json["total"] == 3


def test_corrected_mode_encodes_input_and_adds_headers(monkeypatch):
    monkeypatch.setenv("LAB_CORRECTED_USERNAME", "analyst")
    monkeypatch.setenv("LAB_CORRECTED_PASSWORD", "StrongCorrectedPassword!")
    lab = create_lab("corrected", testing=True)
    client = lab.test_client()
    search = client.get("/search", query_string={"q": PAYLOAD})
    assert PAYLOAD.encode() not in search.data
    assert b"&lt;script&gt;" in search.data
    assert "Content-Security-Policy" in search.headers
    assert client.get("/api/users").status_code == 401
    with client.session_transaction() as state:
        state["lab_csrf"] = "lab-token"
    old_creds = client.post("/login", data={"username": "admin", "password": "admin123", "csrf_token": "lab-token"})
    assert b"Login FAILED" in old_creds.data
    valid = client.post("/login", data={"username": "analyst", "password": "StrongCorrectedPassword!", "csrf_token": "lab-token"})
    assert b"Login SUCCESS" in valid.data


def test_corrected_mode_requires_csrf():
    lab = create_lab("corrected", testing=True)
    response = lab.test_client().post("/comment", data={"comment": "hello"})
    assert response.status_code == 400
