import json
import threading
from http.client import HTTPConnection

import pytest

from analyzer import web

SECRET = "Zebra!Quilt-Mango7Vortex"
JSON = {"Content-Type": "application/json"}


@pytest.fixture(scope="module")
def port():
    server = web.make_server(0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def request(port, method, path, body=None, headers=JSON):
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request(method, path, body=body, headers=headers)
    response = connection.getresponse()
    text = response.read().decode()
    connection.close()
    return response, text


def post(port, path, data, headers=JSON):
    return request(port, "POST", path, json.dumps(data), headers)


def test_listens_on_loopback_only():
    with web.make_server(0) as server:
        assert server.server_address[0] == "127.0.0.1"


@pytest.mark.parametrize("path", ["/", "/app.js", "/style.css"])
def test_serves_page_with_security_headers(port, path):
    response, text = request(port, "GET", path, headers={})
    assert response.status == 200 and text
    assert response.headers["Cache-Control"] == "no-store"
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]


@pytest.mark.parametrize("path", ["/nope", "/../web.py", "/static/app.js"])
def test_serves_nothing_else(port, path):
    assert request(port, "GET", path, headers={})[0].status == 404


def test_analyze_without_echo_or_logging(port, capfd):
    response, text = post(port, "/api/analyze", {"password": SECRET})
    assert response.status == 200
    assert json.loads(text)["rating"] == "Very Strong"
    out, err = capfd.readouterr()
    assert SECRET not in text + out + err


@pytest.mark.parametrize(
    "body", ["", "not json " + SECRET, "[1]", "{}", '{"password": ""}',
             '{"password": 5}', json.dumps({"password": "a" * 1025}),
             "x" * 20000],
)
def test_bad_analyze_requests(port, body):
    response, text = request(port, "POST", "/api/analyze", body)
    assert response.status == 400
    assert SECRET not in text


@pytest.mark.parametrize(
    "headers",
    [{"Content-Type": "text/plain"},
     {**JSON, "Origin": "http://evil.example"},
     {**JSON, "Host": "evil.example"}],
)
def test_rejects_other_sites(port, headers):
    response, _ = post(port, "/api/analyze", {"password": SECRET}, headers)
    assert response.status == 403


def test_generate(port):
    response, text = post(port, "/api/generate", {"length": 20})
    assert response.status == 200
    assert len(json.loads(text)["password"]) == 20


@pytest.mark.parametrize("length", [11, 1025, "16", 16.5, True, None])
def test_generate_rejects_bad_length(port, length):
    assert post(port, "/api/generate", {"length": length})[0].status == 400
