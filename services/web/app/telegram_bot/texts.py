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

# Typed commands.
ALIASES = {"/start": "home", "/menu": "home", "/connect": "connect", "/devices": "devices", "/help": "help",
           "/users": "users"}
COMMANDS = [{"command": "start", "description": "Меню"},
            {"command": "connect", "description": "Подключить устройство"},
            {"command": "help", "description": "Помощь"}]
KINDS = {"openvpn": "OpenVPN", "relay": "Apple Relay", "xray": "Xray"}
HOME, BACK = ("Главное меню", "home"), ("Назад", "home")
PAGE = 10                   # clients per page in the admin's list (two a row)
WIZARD_TTL = 900            # seconds an unfinished "add a user" waits for the admin
DAYS = ((30, "30 дн."), (90, "90 дн."), (365, "1 год"))

# iOS refuses a new profile over one signed with an earlier certificate, and an installed profile
# whose device was removed blocks the way to the new one.
REMOVE_PROFILE = ("Настройки → Основные → VPN и управление устройством (на Mac: Системные настройки → Основные → "
                  "Управление устройством). В списке он называется «… Relay · имя»")
OLD_PROFILE = f"1. Если на устройстве уже есть старый профиль Relay, удалите его: {REMOVE_PROFILE}.\n"
# The steps under a link. xray: for the one-time link that an admin forwards (KEY_STEPS: the person's own key).
LINK_STEPS = {
    "openvpn": ("1. Установите приложение OpenVPN Connect.\n"
                "2. Откройте ссылку на этом же устройстве и нажмите «Открыть в OpenVPN Connect».\n"
                "3. Включите профиль в приложении.\n\n"
                "Если приложение не открылось, скачайте на той же странице файл .ovpn и откройте его в OpenVPN Connect. "
                "Один профиль работает на всех ваших устройствах."),
    "relay": (OLD_PROFILE + "2. Откройте ссылку в Safari. Если она открылась в Telegram, нажмите значок компаса.\n"
              "3. Нажмите «Установить профиль».\n"
              "4. В Настройках нажмите вверху «Профиль загружен» и установите его.\n\n"
              "Профиль работает на одном устройстве."),
    "xray": ("1. Установите Happ.\n"
             "2. Откройте ссылку, нажмите «Показать мою ссылку», затем «Добавить в Happ».\n"
             "3. В Happ выберите сервер и подключитесь. Если один не работает, выберите другой.\n\n"
             "INCY и v2RayTun тоже подходят."),
}
# Setting up a device: what it is decides the way to connect; the others stay one tap away.
PLATFORMS = {"ios": "iPhone / iPad", "android": "Android", "mac": "Mac", "win": "Windows", "linux": "Linux / роутер"}
PLATFORM_LABELS = {"ios": "iPhone/iPad", "android": "Android", "mac": "Mac", "win": "Windows", "linux": "Linux"}
# (kind, platform; "-": any other) -> (label, URL) of the app; None: no app to offer.
APPS = {("openvpn", "ios"): ("Скачать OpenVPN Connect", "https://apps.apple.com/app/id590379981"),
        ("openvpn", "android"): ("Скачать OpenVPN Connect", "https://play.google.com/store/apps/details?id=net.openvpn.openvpn"),
        ("openvpn", "linux"): None,
        ("openvpn", "-"): ("Скачать OpenVPN Connect", "https://openvpn.net/client/"),
        ("xray", "-"): ("Скачать Happ", "https://www.happ.su/main")}
ABOUT = {"relay": "встроен в iPhone, iPad и Mac, приложение не нужно. Профиль на одно устройство.",
         "openvpn": "приложение OpenVPN Connect. Один профиль на все ваши устройства.",
         "xray": "приложение Happ, INCY или v2RayTun. Одна ссылка на все ваши устройства, в ней несколько серверов."}
KEY_STEPS = ("1. Установите Happ на устройстве, где будет VPN.\n"
             "2. Откройте ссылку на этом же устройстве и нажмите «Добавить в Happ». На другое устройство её передаст QR-код.\n"
             "3. В Happ выберите сервер и подключитесь. Если один не работает, выберите другой.\n\n"
             "INCY и v2RayTun тоже подходят. Ссылка одна на все ваши устройства. Она личная, не пересылайте её.")
LINUX_STEPS = ("1. Установите клиент OpenVPN. На компьютере: пакет openvpn или NetworkManager. На роутере: его клиент OpenVPN.\n"
               "2. Откройте ссылку, скачайте файл .ovpn и добавьте его в клиент.")
# The apps keep private addresses out of the VPN until this is changed, whatever the server allows.
LAN_STEPS = ("\n\nЧтобы открывалась локальная сеть, один раз измените настройку приложения и подключитесь снова. "
             "Happ: в исключённых маршрутах (Excluded routes) удалите 10.0.0.0/8, 172.16.0.0/12 и 192.168.0.0/16. "
             "INCY и v2RayTun: выключите обход локальной сети (Bypass LAN).")
WHAT = {"relay": "профиль", "xray": "доступ Xray"}
HELP = {
    "conn": ("Не подключается\n\n1. Проверьте, что VPN включён в приложении. Откройте любой сайт.\n"
             "2. Переключите сеть: Wi-Fi или мобильный интернет.\n"
             "3. Попробуйте другой способ: «+ Подключить устройство», ваше устройство, кнопка «Через …».\n"
             "4. Если не помогло, получите доступ заново. OpenVPN: кнопка «OpenVPN» в главном меню. "
             "Apple Relay и Xray: нажмите на устройство в главном меню и выберите «Перевыпустить»."),
    "site": ("Не открывается сайт или приложение\n\n1. Выключите и снова включите VPN.\n"
             "2. Попробуйте другой способ подключения.\n"
             "3. Если не открывается только один сайт, напишите администратору его адрес."),
    "slow": ("Медленно\n\n1. Переключите сеть: Wi-Fi или мобильный интернет.\n"
             "2. Попробуйте другой способ подключения. В разных сетях быстрее работают разные способы.\n"
             "3. Выключите VPN на устройствах, где он сейчас не нужен."),
}
ONCE = "\n\nСсылка одноразовая и работает не больше часа."
ENDED = "Ваш доступ закончился или отозван. Чтобы его вернуть, напишите администратору."
SUSPENDED = ("Администратор приостановил ваш доступ. Профили и ключи сохранены: когда доступ вернут, "
             "всё заработает само.")
TOO_MANY = "Слишком много запросов. Попробуйте через час."
ADD_REFUSED = {"name": "Имя клиента не подходит. Можно до 64 знаков: латинские буквы, цифры и _ . @ -. "
                       "Первый знак: буква или цифра.",
               "name_taken": "Клиент {name} уже есть.",
               "username": "Имя в Telegram не подходит: 5–32 латинские буквы, цифры или _.",
               "username_taken": "@{username} уже указан у клиента {other}.",
               "quota": "Вы уже добавили максимум пользователей: {other}. Попросите владельца сервера поднять лимит "
                        "или отзовите доступ у того, кому он больше не нужен."}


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
