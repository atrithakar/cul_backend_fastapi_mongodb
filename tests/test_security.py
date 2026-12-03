import io
import json
import os
import sys
import types
import zipfile

import pytest
from werkzeug.security import generate_password_hash

APP = os.path.join(os.path.dirname(__file__), "..", "app")
sys.path.insert(0, APP)
os.environ["SESSION_SECRET_KEY"] = "test-secret"


class Collection:
    def __init__(self, docs):
        self.docs = docs

    def _match(self, query):
        return [d for d in self.docs if all(d.get(k) == v for k, v in (query or {}).items())]

    async def find_one(self, query):
        return next(iter(self._match(query)), None)

    def find(self, query=None):
        matched = self._match(query)

        class Cursor:
            async def to_list(self, _):
                return matched
        return Cursor()

    async def insert_one(self, doc):
        self.docs.append(doc)

    async def delete_one(self, query):
        for doc in self._match(query):
            self.docs.remove(doc)


DB = {"users": Collection([]), "modules": Collection([])}


async def next_id(_):
    return 1


# Replace the real MongoDB connection before the app is imported.
sys.modules["database"] = types.SimpleNamespace(get_database=lambda: DB, get_next_sequence_value=next_id)

os.chdir(APP)
from fastapi.testclient import TestClient  # noqa: E402
from main import app  # noqa: E402
import repository  # noqa: E402
import storage  # noqa: E402
webui_routes = sys.modules["routers.webui_routes"]


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def make_module(root, latest="1.0.0"):
    write(os.path.join(root, "versions.json"),
          json.dumps({"versions": [{"version": latest}], "latest": latest}))
    write(os.path.join(root, "1.0.0", "include", "demo.h"), "int x;\r\n")
    write(os.path.join(root, "1.0.0", "module_info.json"), "{}")


@pytest.fixture
def client(tmp_path, monkeypatch):
    store = tmp_path / "store"
    make_module(str(store / "demo"))
    write(str(tmp_path / "secret.txt"), "secret")
    monkeypatch.setattr(storage, "BASE_DIR", str(store))
    password = generate_password_hash("pw")
    DB["users"].docs[:] = [
        {"email": e, "password": password, "username": e, "first_name": "a", "last_name": "b"}
        for e in ("me@x.com", "other@x.com", "test@cul.com")
    ]
    DB["modules"].docs[:] = [{"module_id": 1, "module_name": "demo", "associated_user": "me@x.com",
                              "module_url": "https://github.com/me/demo"}]
    return TestClient(app)


def login(client, email):
    client.post("/", data={"email": email, "password": "pw"})


@pytest.mark.parametrize("url", [
    "/files/%2E%2E/%2E%2E", "/files/demo/%2E%2E", "/files/%2E%2E",
    "/get_versions/%2E%2E", "/get_latest_version/%2E%2E",
])
def test_path_traversal_is_refused(client, url):
    assert client.get(url).status_code == 404


def test_download_works_and_skips_symlinks(client, tmp_path):
    os.symlink(tmp_path / "secret.txt", os.path.join(storage.BASE_DIR, "demo", "1.0.0", "leak"))
    response = client.get("/files/demo")
    names = zipfile.ZipFile(io.BytesIO(response.content)).namelist()
    assert "include/demo.h" in names and "leak" not in names


@pytest.mark.parametrize("url", [
    "https://github.com/a/b;id", "https://github.com/a/b && id", "https://github.com/a/$(id)",
    "https://github.com/a/..", "https://evil.com/a/b", "https://github.com/a/b\n",
])
def test_hostile_links_are_refused(url):
    assert repository.module_name_from_url(url) is None


def test_generate_code_requires_a_real_account(client):
    body = {"github_repo_link": "https://github.com/me/new"}
    assert client.post("/generate_code", json=body).status_code == 401
    login(client, "test@cul.com")
    assert client.post("/generate_code", json=body).status_code == 403


@pytest.mark.parametrize("email", ["other@x.com", "test@cul.com"])
def test_only_the_owner_can_delete(client, email):
    login(client, email)
    client.post("/delete_module/1")
    assert DB["modules"].docs and os.path.isdir(os.path.join(storage.BASE_DIR, "demo"))


def test_delete_needs_post_and_works_for_owner(client):
    login(client, "me@x.com")
    assert client.get("/delete_module/1").status_code == 405
    client.post("/delete_module/1")
    assert not DB["modules"].docs


def test_invalid_update_keeps_old_copy(client, monkeypatch):
    monkeypatch.setattr(webui_routes, "clone", lambda url, dest: make_module(dest, latest="../x"))
    login(client, "me@x.com")
    assert client.post("/update_module/1").status_code == 200
    assert storage.latest_version("demo") == "1.0.0"


def test_upload_end_to_end(client, monkeypatch):
    login(client, "me@x.com")
    link = "https://github.com/me/new"
    code = client.post("/generate_code", json={"github_repo_link": link}).json()["generated_code"]

    def fake_clone(url, dest):
        make_module(dest)
        write(os.path.join(dest, "cul_verify.txt"), code)

    monkeypatch.setattr(webui_routes, "clone", fake_clone)
    client.post("/upload_modules", data={"github_repo_link": link})
    assert os.path.isfile(os.path.join(storage.BASE_DIR, "new", "1.0.0", "checksum.txt"))
    assert any(m["module_name"] == "new" for m in DB["modules"].docs)
    assert client.get("/info/new/1.0.0").status_code == 200
    assert client.get("/profile").status_code == 200
    assert client.post("/main_page", data={"module_name": "new"}).status_code == 200
