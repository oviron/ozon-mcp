"""A token Ozon rotated over HTTP has to be in the profile when the server stops.

A refresh token works once. The browser refused the cookies the server handed it
— a "__Secure-" cookie has to be marked secure — and the refusal was only logged
for debugging, so every restart after a rotation came up signed out.
"""

from __future__ import annotations

import time
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from ozon_mcp.session.transport import OzonSession

if TYPE_CHECKING:
    from pathlib import Path


class _Context:
    """Takes cookies on Chromium's terms, unless the browser is gone."""

    def __init__(self) -> None:
        self.saved: dict[str, dict[str, Any]] = {}
        self.gone = False

    def add_cookies(self, cookies: list[dict[str, Any]]) -> None:
        if self.gone:
            raise RuntimeError("Target page, context or browser has been closed")
        if any(c["name"].startswith("__Secure-") and not c.get("secure") for c in cookies):
            raise RuntimeError("Invalid cookie fields")
        self.saved.update({c["name"]: c for c in cookies})

    def close(self) -> None:
        self.gone = True


class _Session(OzonSession):
    """Opens fake browsers instead of real ones."""

    def __init__(self, profile: Path) -> None:
        super().__init__(profile)
        self.opened: list[_Context] = []
        self._open_profile([])

    def _open_profile(self, _args: list[str]) -> None:
        self._context = _Context()
        self._page = SimpleNamespace(is_closed=lambda context=self._context: context.gone)
        self.opened.append(self._context)

    def rotate(self, value: str, user: str = "7") -> None:
        values = {"__Secure-refresh-token": value, "__Secure-user-id": user, "other": "x"}
        jar = [SimpleNamespace(name=name, value=text, expires=None) for name, text in values.items()]
        self._http = SimpleNamespace(cookies=SimpleNamespace(jar=jar))


def test_a_rotated_token_is_accepted_and_outlives_the_browser(tmp_path: Path) -> None:
    session = _Session(tmp_path)
    session.rotate("new")
    session.save_state()
    saved = session.opened[0].saved
    assert saved["__Secure-refresh-token"]["value"] == "new"
    assert saved["__Secure-refresh-token"]["expires"] > time.time()
    assert "other" not in saved


def test_a_browser_closed_by_someone_else_is_reopened_to_save(tmp_path: Path) -> None:
    session = _Session(tmp_path)
    session.opened[0].gone = True
    session.rotate("new")
    session.save_state()
    session.rotate("newer")
    session.save_state()
    session.close()
    assert len(session.opened) == 2
    assert session.opened[1].saved["__Secure-refresh-token"]["value"] == "newer"
    assert session.opened[1].gone


def test_nothing_is_reopened_when_everything_is_saved(tmp_path: Path) -> None:
    session = _Session(tmp_path)
    session.rotate("new")
    session.save_state()
    session.close()
    assert len(session.opened) == 1


def test_a_guest_session_never_replaces_a_login(tmp_path: Path) -> None:
    session = _Session(tmp_path)
    session.rotate("guest", user="0")
    session.close()
    assert not session.opened[0].saved
    assert len(session.opened) == 1
