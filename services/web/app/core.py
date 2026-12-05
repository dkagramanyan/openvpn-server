"""Shared state: the database, the management connection, the collectors and the Telegram bot."""
from __future__ import annotations

import logging
import time

from . import auth, relay_history, sections, telegram_bot, xray
from .collector import Collector
from .db import Database
from .mgmt import Management
from .settings import settings

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("openvpn-ui")

COOKIE = "ovpn_session"
STARTED = time.time()

db = Database(settings.database_url, schema=settings.database_schema)
_mgmt_host, _mgmt_port, _ = settings.management_endpoint()
mgmt = Management(_mgmt_host, _mgmt_port, settings.management_password)
collector = Collector(db, mgmt, settings.poll_interval, settings.status_file,
                      (settings.log_dir / "openvpn.log", settings.log_dir / "oath.log"))
relay_collector = relay_history.RelayCollector(db, collector.set_relay)
section_collector = sections.SectionCollector(db)
xray_watch = xray.OnlineWatcher(db)
limiter = auth.LoginLimiter()
# The Telegram bot: bot_service makes it when it is imported (tests may put another one here).
bot: telegram_bot.Bot | None = None
