from __future__ import annotations

from flask import Flask, jsonify, request
from werkzeug.security import generate_password_hash

from adapters.flask_kadavuchol import KadavucholLoginManager, init_app
from kadavuchol.verify import verify_password


class Store:
    def __init__(self, password: str) -> None:
        self.user = {"id": 1, "password": password}
        self.commits = 0

    def get(self, user):
        return user["password"]

    def set(self, user, encoded: str) -> None:
        user["password"] = encoded

    def commit(self) -> None:
        self.commits += 1


def _app(store: Store) -> Flask:
    app = Flask(__name__)
    manager = KadavucholLoginManager(
        get_hash=store.get,
        set_hash=store.set,
        commit=store.commit,
    )
    init_app(app, manager)

    @app.post("/login")
    def login():
        result = manager.login(store.user, request.form.get("password", ""))
        return jsonify({"verified": result.verified, "upgraded": result.upgraded})

    return app


def test_flask_login_upgrades_weak_werkzeug_hash() -> None:
    old = generate_password_hash("flask passphrase")
    store = Store(old)
    client = _app(store).test_client()

    wrong = client.post("/login", data={"password": "wrong"})
    assert wrong.get_json() == {"verified": False, "upgraded": False}
    assert store.user["password"] == old
    assert store.commits == 0

    good = client.post("/login", data={"password": "flask passphrase"})
    assert good.get_json() == {"verified": True, "upgraded": True}
    assert store.commits == 1
    assert store.user["password"].startswith("$argon2id$")
    assert verify_password("flask passphrase", store.user["password"]).ok is True


def test_flask_manager_does_not_rewrite_a_current_hash() -> None:
    encoded = KadavucholLoginManager(get_hash=lambda _: None, set_hash=lambda *_: None).hash("current passphrase")
    store = Store(encoded)
    client = _app(store).test_client()
    response = client.post("/login", data={"password": "current passphrase"})
    assert response.get_json() == {"verified": True, "upgraded": False}
    assert store.user["password"] == encoded
    assert store.commits == 0
