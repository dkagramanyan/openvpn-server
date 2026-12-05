"""What the bot says, its limits and small formatting helpers."""
from __future__ import annotations

import logging
import re
import time

log = logging.getLogger("telegram")

USERNAME = re.compile(r"^[a-z0-9_]{5,32}$")
ACTIONS_PER_HOUR = 20       # links one Telegram account may ask for
STALE = 60                  # seconds: a message older than this, found after a start or an outage, is dropped
DELETE_AFTER = 600          # seconds after which the bot deletes a message with a key
START_DAYS = 7              # a start link from /add works this long, once
MAX_RETRY_AFTER = 60        # a 429 asking to wait longer than this is not waited for
WORKERS = 4
UNKNOWN_LIMIT = 10000       # unknown accounts remembered for an hour; beyond this they get no answer

# Typed commands, and the labels of the keyboards of 2.7-2.13 (persistent ones stay on phones).
ALIASES = {"openvpn": "openvpn", "/openvpn": "openvpn", "🔐 openvpn": "openvpn",
           "apple relay": "relay", "/relay": "relay", "🍏 apple relay": "relay",
           "xray": "xray", "/xray": "xray", "🚀 xray": "xray",
           "пароль от сайта": "home", "portal password": "home", "🔑 пароль от портала": "home", "/password": "home",
           "мой доступ": "home", "status": "home", "ℹ️ мой доступ": "home", "/status": "home",
           "мои подключения": "devices", "/configs": "devices", "/devices": "devices",
           "помощь": "help", "❓ помощь": "help", "/help": "help", "/start": "home", "/menu": "home",
           "/connect": "connect", "/users": "users"}
COMMANDS = [{"command": "start", "description": "Меню"},
            {"command": "connect", "description": "Подключить устройство"},
            {"command": "devices", "description": "Мои устройства"},
            {"command": "help", "description": "Помощь"}]
KINDS = {"openvpn": "OpenVPN", "relay": "Apple Relay", "xray": "Xray"}
HOME, BACK = ("Главное меню", "home"), ("Назад", "home")
PAGE = 10                   # clients per page in the admin's list (two a row)
WIZARD_TTL = 900            # seconds an unfinished "add a user" waits for the admin
DAYS = ((30, "30 дн."), (90, "90 дн."), (365, "1 год"))

# The steps after a link, when the bot does not know the device (a typed /openvpn, a button of 2.14).
LINK_STEPS = {
    "openvpn": ("1. Поставьте приложение OpenVPN Connect.\n"
                "2. Откройте ссылку на этом же устройстве и нажмите «Открыть в OpenVPN Connect».\n"
                "3. Включите профиль в приложении.\n\n"
                "Если приложение не открылось, скачайте на той же странице файл .ovpn и откройте его в OpenVPN Connect. "
                "Один профиль работает на всех ваших устройствах."),
    "relay": ("1. Откройте ссылку в Safari (если она открылась в Telegram, нажмите значок компаса).\n"
              "2. Нажмите «Установить профиль».\n"
              "3. В Настройках нажмите вверху «Профиль загружен» и установите его.\n\n"
              "Профиль работает на одном устройстве."),
    "xray": ("1. Поставьте v2RayTun (на компьютер — Hiddify).\n"
             "2. Откройте ссылку, нажмите «Показать мой ключ» и скопируйте ключ.\n"
             "3. В v2RayTun нажмите «+», выберите «Импорт из буфера обмена» и подключитесь.\n\n"
             "Ключ показывается по ссылке 10 минут после первого открытия, так что добавьте его сразу. "
             "Ключ работает на одном устройстве."),
}
# Setting up a device (2.15): what it is decides the way to connect; the others stay one tap away.
PLATFORMS = {"ios": "iPhone / iPad", "android": "Android", "mac": "Mac", "win": "Windows", "linux": "Linux / роутер"}
PLATFORM_LABELS = {"ios": "iPhone/iPad", "android": "Android", "mac": "Mac", "win": "Windows", "linux": "Linux"}
APPS = {("openvpn", "ios"): ("OpenVPN Connect", "Открыть App Store", "https://apps.apple.com/app/id590379981"),
        ("openvpn", "mac"): ("OpenVPN Connect", "Скачать OpenVPN Connect", "https://openvpn.net/client/"),
        ("openvpn", "android"): ("OpenVPN Connect", "Открыть Google Play",
                                 "https://play.google.com/store/apps/details?id=net.openvpn.openvpn"),
        ("openvpn", "win"): ("OpenVPN Connect", "Скачать OpenVPN Connect", "https://openvpn.net/client/"),
        ("xray", "ios"): ("v2RayTun", "Открыть App Store", "https://apps.apple.com/app/id6476628951"),
        ("xray", "mac"): ("v2RayTun", "Открыть App Store", "https://apps.apple.com/app/id6476628951"),
        ("xray", "android"): ("v2RayTun", "Открыть Google Play", "https://play.google.com/store/apps/details?id=com.v2raytun.android"),
        ("xray", "win"): ("Hiddify", "Скачать Hiddify", "https://github.com/hiddify/hiddify-app/releases"),
        ("xray", "linux"): ("Hiddify", "Скачать Hiddify", "https://github.com/hiddify/hiddify-app/releases")}
ABOUT = {"relay": "без приложений, встроен в iPhone, iPad и Mac; профиль на одно устройство.",
         "openvpn": "приложение OpenVPN Connect; один профиль на все ваши устройства.",
         "xray": "приложение v2RayTun или Hiddify; работает, когда OpenVPN не подключается. Ключ на одно устройство."}
KEY_STEPS = {
    "openvpn": ("Откройте ссылку на этом устройстве и нажмите «Открыть в OpenVPN Connect», затем включите профиль. "
                "Если приложение не открылось, скачайте там файл .ovpn и откройте его в приложении."),
    "relay": ("1. Откройте ссылку в Safari (если она открылась в Telegram, нажмите значок компаса).\n"
              "2. Нажмите «Установить профиль».\n"
              "3. В Настройках нажмите вверху «Профиль загружен» и установите его."),
    "xray": ("Откройте ссылку, нажмите «Показать мой ключ» и скопируйте ключ. В приложении нажмите «+» → "
             "«Импорт из буфера обмена» и подключитесь. Ключ показывается 10 минут после первого открытия."),
}
WHAT = {"relay": "профиль", "xray": "ключ"}
HELP = {
    "conn": ("Не подключается\n\n1. Проверьте, что VPN включён в приложении, и откройте любой сайт.\n"
             "2. Переключите сеть: Wi-Fi или мобильный интернет.\n"
             "3. Попробуйте другой способ: на iPhone и Mac — Apple Relay, на других устройствах — Xray.\n"
             "4. Не помогло — перевыпустите профиль или ключ в «Мои устройства»."),
    "site": ("Не открывается сайт или приложение\n\n1. Выключите и снова включите VPN.\n"
             "2. Попробуйте другой способ подключения.\n"
             "3. Если не открывается только один сайт, напишите администратору его адрес."),
    "slow": ("Медленно\n\n1. Переключите сеть: Wi-Fi или мобильный интернет.\n"
             "2. Попробуйте другой способ подключения: в разных сетях быстрее разные.\n"
             "3. Выключите VPN на устройствах, где он сейчас не нужен."),
}
ONCE = "\n\nСсылка одноразовая и работает час."
ENDED = "Ваш доступ закончился или отозван. Чтобы его вернуть, напишите администратору."
SUSPENDED = ("Доступ приостановлен администратором: устройства сейчас не подключаются. Профили и ключи сохранены, "
             "когда доступ вернут, всё заработает без новой настройки.")
TOO_MANY = "Слишком много запросов. Попробуйте через час."
ADD_REFUSED = {"name": "Имя клиента не подходит: до 64 латинских букв, цифр и знаков _ . @ -, первый знак — буква или цифра.",
               "name_taken": "Клиент {name} уже есть.",
               "username": "Имя в Telegram не подходит: 5–32 латинские буквы, цифры или _.",
               "username_taken": "@{username} уже указан у клиента {other}.",
               "quota": "Вы уже добавили столько пользователей, сколько разрешено ({other}). Попросите владельца сервера "
                        "поднять лимит или отзовите доступ тому, кому он больше не нужен."}


def normalize(username: str) -> str:
    """Telegram username as stored: no "@", lower case. Raises ValueError when invalid."""
    value = username.strip().removeprefix("@").lower()
    if not USERNAME.match(value):
        raise ValueError("A Telegram username has 5–32 letters, digits or underscores")
    return value


def day(ts: float) -> str:
    return time.strftime("%d.%m.%Y", time.localtime(ts))


def clock(ts: float) -> str:
    return time.strftime("%H:%M", time.localtime(ts))


def size(n: int) -> str:
    for unit, scale in (("ГБ", 1 << 30), ("МБ", 1 << 20), ("КБ", 1 << 10)):
        if n >= scale:
            return f"{n / scale:.1f} {unit}".replace(".", ",")
    return f"{n} Б"


def usable(info: dict) -> bool:
    """The client may connect now: a valid certificate and not suspended."""
    return bool(info["valid"]) and not info.get("suspended")


def ago(ts: float) -> str:
    seconds = max(0, time.time() - ts)
    if seconds < 120:
        return "только что"
    if seconds < 3600:
        return f"{int(seconds // 60)} мин назад"
    if seconds < 86400:
        return f"{int(seconds // 3600)} ч назад"
    return f"{int(seconds // 86400)} дн. назад"





ALL = "all"
ADMIN_VERBS = {"users", "add", "wa", "u", "nu", "ux", "ug", "ul", "ui", "ur", "us", "ud", "uk", "rq", "rqs", "find",
               "srv", "rs", "mute", "adm", "am", "bc"}
OWNER_VERBS = {"srv", "rs", "mute", "adm", "am", "bc"}      # the owner's chat only, not bot admins
STATE = {True: "работает", False: "не работает", None: "нет данных"}
HOLD = 60                   # seconds a part has to be down before the owner hears of it
MUTE = 3600                 # "Тихо 1 ч"
CONFIRM_TTL = 120           # seconds a "Да, перезапустить" or "Отправить" stays good
QUOTAS = (5, 10, 20, 50, None)      # what the owner picks as a bot admin's limit of users; None: no limit
BROADCAST_PAUSE = 0.05      # between two messages of a broadcast (Telegram allows about 30 a second)
TARGETS = {"all": "всем", "xray": "пользователям с ключами Xray", "relay": "пользователям Apple Relay"}
# The filters of the users list: label, test.
FILTERS = {"all": ("все", lambda c: True), "on": ("в сети", lambda c: c.get("online")),
           "none": ("без устройств", lambda c: not c.get("used") and not c.get("online")),
           "sus": ("приостановлены", lambda c: c.get("suspended"))}
