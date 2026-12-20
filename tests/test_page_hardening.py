"""Two more things the local page refuses. Neither let anyone read the report; both are cheap to close."""

from __future__ import annotations

import http.client
import threading

import pytest

from muster.model import Report
from muster.server import COOKIE, Server


@pytest.fixture
def server():
    readings = []

    def scan(progress):
        readings.append(1)
        return Report(tool_version="0", generated_at="2026-12-17T00:00:00+00:00", host="test", project=None)

    srv = Server(scan)
    srv.readings = readings
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def ask(server, path, **headers):
    port = server.server_address[1]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.putrequest("GET", path, skip_host=True)
    conn.putheader("Host", f"127.0.0.1:{port}")
    for name, value in headers.items():
        conn.putheader(name.replace("_", "-"), value)
    conn.endheaders()
    response = conn.getresponse()
    response.read()
    conn.close()
    return response


def test_the_token_redirect_only_leads_back_to_the_page(server):
    token = server.token
    assert ask(server, f"/?t={token}").getheader("Location") == "/"
    assert ask(server, f"/report.json?t={token}").getheader("Location") == "/report.json"
    for path in ("/\\evil.example/", "/\\\\evil.example", "/%5Cevil.example", "/anything/else"):
        response = ask(server, f"{path}?t={token}")
        assert response.status == 303 and response.getheader("Location") == "/", path   # it was the path as given


BACKGROUND = [("no-cors", "image"), ("no-cors", "script"), ("no-cors", "style"), ("cors", "empty"), ("no-cors", "empty"),
              ("navigate", "iframe"), ("navigate", "frame"), ("navigate", "embed"), ("navigate", "object"),
              ("websocket", "websocket"), ("", ""), ("navigate", ""), ("", "document")]


def test_what_another_page_loads_in_the_background_is_refused_and_starts_no_reading(server):
    cookie = f"{COOKIE}={server.token}"
    for site in ("cross-site", "same-site", "Cross-Site", " same-site "):
        for mode, dest in BACKGROUND:
            for path in ("/", "/report.json"):
                response = ask(server, path, Cookie=cookie, Sec_Fetch_Site=site, Sec_Fetch_Mode=mode, Sec_Fetch_Dest=dest)
                assert response.status == 403, (site, mode, dest, path)
    assert server.readings == []


def test_the_page_itself_and_other_clients_are_answered_as_before(server):
    cookie = f"{COOKIE}={server.token}"
    # The address typed or opened from the terminal, the page's own refresh, and its link to the JSON.
    for site, mode, dest in (("none", "navigate", "document"), ("same-origin", "navigate", "document"),
                             ("same-origin", "no-cors", "style"), ("same-origin", "cors", "empty")):
        assert ask(server, "/", Cookie=cookie, Sec_Fetch_Site=site, Sec_Fetch_Mode=mode, Sec_Fetch_Dest=dest).status == 200
    # A client that sends no such header: a script, curl, or a browser too old to send them.
    assert ask(server, "/", Cookie=cookie).status == 200
    assert ask(server, "/report.json", Cookie=cookie).status == 200
    # Without the cookie nothing is answered, whatever the headers say.
    assert ask(server, "/", Sec_Fetch_Site="none", Sec_Fetch_Mode="navigate", Sec_Fetch_Dest="document").status == 403


def test_a_link_followed_from_a_page_on_another_port_still_opens_the_page(server):
    """The address muster prints may be clicked in a page: a web terminal or a notebook served from another port of
    127.0.0.1. That page is the same site. The first answer moves the token into the cookie, and the browser then
    asks for the page with the cookie and the same Sec-Fetch headers as before."""
    followed = {"Sec_Fetch_Site": "same-site", "Sec_Fetch_Mode": "navigate", "Sec_Fetch_Dest": "document"}
    first = ask(server, f"/?t={server.token}", **followed)
    assert first.status == 303 and first.getheader("Location") == "/"
    cookie = first.getheader("Set-Cookie").split(";")[0]
    assert ask(server, "/", Cookie=cookie, **followed).status == 200
    assert ask(server, "/report.json", Cookie=cookie, **followed).status == 200


def test_a_link_followed_from_another_site_gets_its_redirect(server):
    # After the redirect a browser keeps a SameSite=Strict cookie back from a navigation another site began, so
    # the page then asks for the address again. That is the cookie's doing and was so before this rule.
    followed = {"Sec_Fetch_Site": "cross-site", "Sec_Fetch_Mode": "navigate", "Sec_Fetch_Dest": "document"}
    assert ask(server, f"/?t={server.token}", **followed).status == 303
    assert ask(server, "/", **followed).status == 403
