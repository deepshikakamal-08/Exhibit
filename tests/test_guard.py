"""Only the engine's own screen may use it: the names it answers to, and the sites whose requests it takes."""
import http.client
import socket
import threading
import time

import pytest
import uvicorn
from conftest import ENGINE
from fastapi.testclient import TestClient

from engine import api, cases, config

LINE = b"Dec 20 12:01:00 examportal portal[1]: Accepted password for ada from 10.0.0.1 port 5001\n"
GOOD_HOSTS = ["127.0.0.1:{port}", "localhost:{port}", "LOCALHOST:{port}"]
BAD_HOSTS = ["evil.example", "evil.example:{port}", "127.0.0.1", "localhost", "127.0.0.1:80", "localhost:8000", "192.168.1.10:{port}", "0.0.0.0:{port}",
             "[::1]:{port}", "127.0.0.1.evil.example:{port}", "localhost.:{port}", "evil.example@localhost:{port}", "localhost:{port}, evil.example", ""]
GOOD_ORIGINS = ["http://127.0.0.1:{port}", "http://localhost:{port}"]
BAD_ORIGINS = ["https://evil.example", "http://evil.example:{port}", "null", "", "https://127.0.0.1:{port}", "http://127.0.0.1", "http://127.0.0.1:8000",
               "http://localhost:3000", "http://localhost:{port}.evil.example", "file://"]


@pytest.fixture(scope="module")
def port(tmp_path_factory):
    """The real server on a free port, so the real Host header and the real port are tested."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        free = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(api.app, host="127.0.0.1", port=free, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(config, "CASES", tmp_path_factory.mktemp("cases"))
        thread.start()
        while not server.started:
            time.sleep(0.02)
        yield free
        server.should_exit = True
        thread.join(10)


def ask(port, method, path, hosts, origins=(), body=b"", kind="application/json"):
    link = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    link.putrequest(method, path, skip_host=True)
    for name, values in (("Host", hosts), ("Origin", origins)):
        for value in values:
            link.putheader(name, value.format(port=port))
    link.putheader("Content-Type", kind)
    link.putheader("Content-Length", str(len(body)))
    link.endheaders(body)
    answer = link.getresponse()
    text = answer.read()
    link.close()
    return answer.status, text


def upload(port, **who):
    body = b'--x\r\nContent-Disposition: form-data; name="files"; filename="auth.log"\r\n\r\n' + LINE + b"\r\n--x--\r\n"
    return ask(port, "POST", "/cases?short=true", body=body, kind="multipart/form-data; boundary=x", **who)


@pytest.mark.parametrize("host", GOOD_HOSTS)
def test_own_names_work(port, host):
    assert ask(port, "GET", "/cases", [host])[0] == 200
    assert upload(port, hosts=[host])[0] == 200


@pytest.mark.parametrize("host", BAD_HOSTS)
@pytest.mark.parametrize("method, path", [("GET", "/"), ("GET", "/cases"), ("GET", "/live"), ("GET", "/openapi.json"), ("POST", "/cases/live")])
def test_other_names_are_refused_everywhere(port, host, method, path):
    status, text = ask(port, method, path, [host])
    assert status == 403 and b"127.0.0.1 or localhost" in text


def test_no_host_or_two_hosts(port):
    assert ask(port, "GET", "/cases", [])[0] in (400, 403)
    assert ask(port, "GET", "/cases", ["localhost:{port}", "evil.example"])[0] in (400, 403)


@pytest.mark.parametrize("origin", GOOD_ORIGINS)
@pytest.mark.parametrize("host", GOOD_HOSTS[:2])
def test_the_own_screen_can_post(port, host, origin):
    assert upload(port, hosts=[host], origins=[origin])[0] == 200


@pytest.mark.parametrize("origin", BAD_ORIGINS)
def test_a_post_from_another_site_starts_nothing(port, origin, monkeypatch):
    for name in ("snapshot", "create_steps", "lines", "report_case"):
        monkeypatch.setattr(cases, name, lambda *_, **__: pytest.fail("the request went through"))
    who = {"hosts": ["127.0.0.1:{port}"], "origins": [origin]}
    for path in ("/cases/live", "/cases/live?stream=true", "/cases/0123456789abcdef/lines", "/cases/0123456789abcdef/report"):
        assert ask(port, "POST", path, body=b"[]", **who)[0] == 403
    assert upload(port, **who)[0] == 403


def test_two_origins_are_refused_when_one_is_foreign(port):
    assert upload(port, hosts=["127.0.0.1:{port}"], origins=["http://127.0.0.1:{port}", "https://evil.example"])[0] == 403


def test_no_answer_allows_another_site_to_read(port):
    link = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    link.request("GET", "/cases", headers={"Origin": "https://evil.example"})
    answer = link.getresponse()
    answer.read()
    assert not [h for h, _ in answer.getheaders() if h.lower().startswith("access-control")]


def test_the_port_is_the_one_in_use():
    """Not a fixed number: the same address is refused when the engine listens on another port."""
    assert TestClient(api.app, base_url=ENGINE).get("/live").status_code == 200
    assert TestClient(api.app, base_url="http://127.0.0.1:9000").get("/live", headers={"host": "127.0.0.1:8001"}).status_code == 403
