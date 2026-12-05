"""Telegram bot: a client gets its own profile links and manages its devices.

The admin writes the client's Telegram username on the client page. The first message from that
username binds its numeric Telegram id, which alone is trusted from then on (usernames can be
changed and taken by someone else). A one-time start link from /add binds whoever opens it.
Long polling: no port to open, one poller per bot token; updates are handled by a few workers,
one at a time per chat.

One menu message per chat (a "screen"): a press on a button under it edits it in place; a typed
command sends a new screen and deletes the old one (or takes its buttons away when Telegram no longer
lets it be deleted). Bot admins (Settings → Telegram) add clients and manage the ones they added;
the owner's admin chat manages every client.
"""
from __future__ import annotations

from .api import AddRefused, Api, ApiError, Refused
from .bot import Bot
from .texts import SUSPENDED, normalize

__all__ = ['AddRefused', 'Api', 'ApiError', 'Bot', 'Refused', 'normalize', 'SUSPENDED']
