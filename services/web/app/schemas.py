"""Request bodies of the admin API."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from . import network, relay


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class PasswordBody(BaseModel):
    current: str = Field(max_length=256)
    new: str = Field(min_length=8, max_length=256)


class NewClientBody(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    days: int | None = Field(default=None, ge=1, le=3650)
    passphrase: str | None = Field(default=None, max_length=256)
    static_ip: str | None = Field(default=None, max_length=15)
    tfa: bool = False
    guest: bool = False
    note: str = Field(default="", max_length=500)


class ReasonBody(BaseModel):
    reason: str | None = None


class DaysBody(BaseModel):
    days: int | None = Field(default=None, ge=1, le=3650)


class TfaBody(BaseModel):
    enabled: bool


class DisconnectBody(BaseModel):
    cid: int | None = None


class StaticIpBody(BaseModel):
    ip: str | None = Field(default=None, max_length=15)


class NoteBody(BaseModel):
    note: str = Field(default="", max_length=500)


class ConfigBody(BaseModel):
    content: str = Field(max_length=200_000)


class TfaEnforceBody(BaseModel):
    enforced: bool


class AccessBody(BaseModel):
    guest: bool


class TelegramSettingsBody(BaseModel):
    token: str | None = Field(default=None, max_length=128)    # None keeps the saved token, "" removes it
    admin_chat_id: int | None = None


class XrayBody(BaseModel):
    enabled: bool
    inbound_ids: list[int] = Field(default=[], max_length=20)


class XrayProtocolBody(BaseModel):
    kind: Literal["reality", "xhttp", "hysteria2"]
    port: int = Field(ge=1, le=65535)


class XrayLinkBody(BaseModel):
    renew: bool = False


class TelegramBody(BaseModel):
    username: str = Field(max_length=64)


class RouterBody(BaseModel):
    address: str = Field(default="", max_length=300)


class RouterKeyBody(BaseModel):
    replace: bool = False


class ShareBody(BaseModel):
    hours: int = Field(default=24, ge=1, le=24 * 30)
    kind: Literal["openvpn", "relay", "xray"] = "openvpn"


class EmailKeysBody(BaseModel):
    to: str = Field(min_length=3, max_length=254)
    kinds: list[Literal["openvpn", "relay", "xray"]] = Field(min_length=1, max_length=3)
    hours: int = Field(default=72, ge=1, le=24 * 30)


class MailTestBody(BaseModel):
    to: str = Field(min_length=3, max_length=254)


class ControlChannelBody(BaseModel):
    per_client: bool


class RemoteBody(BaseModel):
    host: str = Field(min_length=1, max_length=253)
    ports: dict[str, int] = {}          # public port per protocol, e.g. {"udp": 1197, "tcp": 1196}


class TelegramAdminBody(BaseModel):
    account: str = Field(min_length=1, max_length=64)     # @username or numeric Telegram ID


class AdminQuotaBody(BaseModel):
    max_clients: int | None = Field(default=None, ge=0, le=10000)     # None: no limit


class ConfigLimitBody(BaseModel):
    limit: int | None = Field(default=None, ge=0, le=100)     # None: the default of Settings


class SuspendBody(BaseModel):
    suspended: bool


class NetworkUpdate(network.NetworkSettings):
    """The whole Settings → Network form: network settings, relay switch and URL, profile address."""
    relay_settings: relay.RelaySettings | None = Field(default=None, alias="relay")
    remote: RemoteBody | None = None
