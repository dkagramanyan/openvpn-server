"""End-to-end API tests against a throwaway PKI built with openssl (no easy-rsa needed).

Importing this module puts the environment in place before app.main is imported; the tests of this
package share it, one server for all of them, and run in file order (test_01 ... test_10)."""
import base64 as _b64
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "services/web"))

# settings is a module-level singleton: the environment must be in place before app.main is imported.
TMP = Path(tempfile.mkdtemp(prefix="ovpn-ui-test-"))
os.environ.update({
    "OPENVPN_DIR": str(TMP), "OVPN_BIN_DIR": str(ROOT / "services/openvpn/bin"), "OVPN_LOG_DIR": str(TMP / "log"),
    "EASYRSA_DIR": "/nonexistent", "MGMT_PORT": "1", "OPENVPN_ADMIN_PASSWORD": "test-password",
    "OVPN_UI_POLL_INTERVAL": "60",
})

CA_CNF = """
[ca]
default_ca = easyrsa
[easyrsa]
dir = {pki}
database = $dir/index.txt
new_certs_dir = $dir/certs_by_serial
serial = $dir/serial
certificate = $dir/ca.crt
private_key = $dir/private/ca.key
default_md = sha256
unique_subject = no
policy = pol
x509_extensions = client
[pol]
commonName = supplied
[client]
basicConstraints = CA:FALSE
extendedKeyUsage = clientAuth
[server]
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
"""


def ossl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def issue(pki, name, ext, start, end):
    ossl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(pki / "private" / f"{name}.key"))
    ossl("req", "-new", "-key", str(pki / "private" / f"{name}.key"), "-subj", f"/CN={name}",
         "-out", str(pki / "reqs" / f"{name}.req"))
    ossl("ca", "-batch", "-config", str(pki / "ca.cnf"), "-extensions", ext, "-startdate", start, "-enddate", end,
         "-in", str(pki / "reqs" / f"{name}.req"), "-out", str(pki / "issued" / f"{name}.crt"), "-notext")


def build_env():
    pki = TMP / "pki"
    for d in ("private", "reqs", "issued", "certs_by_serial", "revoked/certs_by_serial"):
        (pki / d).mkdir(parents=True)
    for d in ("config", "clients", "staticclients", "db", "log"):
        (TMP / d).mkdir()
    (pki / "ca.cnf").write_text(CA_CNF.format(pki=pki))
    (pki / "index.txt").write_text("")
    (pki / "serial").write_text("1000\n")
    ossl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(pki / "private" / "ca.key"))
    ossl("req", "-x509", "-new", "-key", str(pki / "private" / "ca.key"), "-subj", "/CN=Test CA", "-days", "3650",
         "-out", str(pki / "ca.crt"))
    issue(pki, "server", "server", "20260101000000Z", "20360101000000Z")
    issue(pki, "alice", "client", "20260101000000Z", "20360101000000Z")
    issue(pki, "old", "client", "20200101000000Z", "20210101000000Z")
    issue(pki, "bob", "client", "20260101000000Z", "20360101000000Z")
    # revoke bob the way easy-rsa does: index entry -> R, certificate moved under revoked/
    ossl("ca", "-batch", "-config", str(pki / "ca.cnf"), "-revoke", str(pki / "issued" / "bob.crt"),
         "-crl_reason", "keyCompromise")
    serial = subprocess.run(["openssl", "x509", "-in", str(pki / "issued" / "bob.crt"), "-noout", "-serial"],
                            check=True, capture_output=True, text=True).stdout.strip().split("=")[1]
    shutil.move(pki / "issued" / "bob.crt", pki / "revoked" / "certs_by_serial" / f"{serial}.crt")
    ossl("ca", "-batch", "-config", str(pki / "ca.cnf"), "-gencrl", "-crldays", "180", "-out", str(pki / "crl.pem"))
    (pki / "ta.key").write_text("#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n"
                                "00\n-----END OpenVPN Static key V1-----\n")
    # Pin the listening sockets so the tests do not depend on the
    # deployment-specific values in the repository's server.conf.
    conf = re.sub(r"(?m)^\s*local\s+.*\n", "", (ROOT / "services/openvpn/defaults/server.conf").read_text())
    conf = conf.replace("proto udp\n", "proto udp\nlocal * 1197 udp\nlocal * 1196 tcp\n", 1)
    conf += 'push "route 203.0.113.0 255.255.255.0"\npush "route 10.9.0.0 255.255.255.0"\n'
    (TMP / "server.conf").write_text(conf)
    shutil.copy(ROOT / "services/openvpn/defaults/client.conf", TMP / "config" / "client.conf")
    (TMP / "clients" / "oath.secrets").write_text("alice:3132333435363738393031323334353637383930\n")


build_env()

from app.core import db  # noqa: E402,F401  (after build_env; tests/relay-stack.py uses env.db)


class Answer:
    """A response's status and JSON body, for answers that do not come over HTTP."""
    def __init__(self, status_code, body):
        self.status_code, self._body = status_code, body

    def json(self):
        return self._body


def authorize(token=""):
    """The relay policy's answer for a credential (relay.check, as policy_server.py gives it)."""
    from app import relay
    policy, reason, client = relay.check(db, token)
    if policy is None:
        return Answer(403, {"detail": "Relay access denied", "reason": reason, "client": client})
    return Answer(200, policy)

H = {"X-Requested-With": "fetch"}


def download(client):
    response = client.post("/api/clients/alice/relay.mobileconfig", headers=H)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-type"] == "application/x-apple-aspen-config"
    assert 'alice-relay.mobileconfig' in response.headers["content-disposition"]
    profile = plistlib.loads(response.content)
    auth = profile["PayloadContent"][0]["Relays"][0]["AdditionalHTTPHeaderFields"]["Authorization"]
    return profile, auth



# -- united clients: OpenVPN and the Apple relay together -------------------------
def relay_session(identifier, name, now, **changes):
    row = dict(id=identifier, client=name, credential_id="cred-" + name, transport="http3", started_at=now - 120,
               last_seen=now, active=2, accepted=5, denied=1, failed=0, bytes_up=1000, bytes_down=5000, uncounted_flows=0)
    return {**row, **changes}


class FakeTelegram:
    def __init__(self):
        self.sent, self.edits, self.deleted, self.calls = [], [], [], []
        self.answered, self.notes, self.log, self.photos = [], [], [], []

    def call(self, method, http_timeout=15, **params):
        self.calls.append(method)
        self.log.append((method, params))
        for row in (params.get("reply_markup") or {}).get("inline_keyboard", []):
            for button in row:          # Telegram refuses the whole message over a button of more than 64 bytes
                assert len(button.get("callback_data", "").encode()) <= 64, button
        if method == "editMessageReplyMarkup":
            return True
        if method == "answerCallbackQuery":
            self.answered.append(params["callback_query_id"])
            self.notes.append(params.get("text"))
            return True
        if method == "editMessageText":
            self.edits.append(params)
            return True
        if method == "deleteMessage":
            self.deleted.append((params["chat_id"], params["message_id"]))
            return True
        if method == "getMe":
            return {"id": 1, "is_bot": True, "username": "access_bot"}
        if method == "setMyCommands":
            return True
        if method == "sendPhoto":
            self.photos.append(params)
            return {"message_id": 1000 + len(self.photos)}
        assert method == "sendMessage"
        self.sent.append(params)
        return {"message_id": len(self.sent)}

    @property
    def text(self):
        return self.sent[-1]["text"]

    @property
    def screen(self):
        """The menu shown last: a new screen or an edit of one."""
        return next(p for m, p in reversed(self.log) if m in ("sendMessage", "editMessageText"))

    def screens(self):
        """First lines of the menus sent (not edits), in order."""
        return [p["text"].split("\n")[0] for p in self.sent]


def labels(message):
    return [b["text"] for row in (message.get("reply_markup") or {}).get("inline_keyboard", []) for b in row]


def data_of(message, label):
    return next(b["callback_data"] for row in message["reply_markup"]["inline_keyboard"] for b in row if b["text"] == label)


def tg(text, sender=1001, username="Alice_TG", kind="private"):
    return {"chat": {"id": sender, "type": kind}, "text": text,
            "from": {"id": sender, "username": username, "first_name": "Alice"}}

# -- device-bound relay profiles (2.10) -------------------------------------------------------
# An ACME client that does what iOS 18.7 did (tests/iphone): HTTP/1.1, ES256 with kid, one
# permanent-identifier, an empty device-attest-01 answer, a POST-as-GET of the order after
# finalize, a P-256 CSR with key usage and extended key usage. Keys and signatures come from
# the openssl command line; the DER handling here is independent of the server's.
ACME_BASE = "https://vpn.example.com"


def _b64u(data):
    return _b64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _der_ints(sig):
    """(r, s) from a DER ECDSA signature."""
    assert sig[0] == 0x30
    i = 2 if sig[1] < 0x80 else 2 + (sig[1] & 0x7F)
    out = []
    for _ in range(2):
        assert sig[i] == 0x02
        n = sig[i + 1]
        out.append(int.from_bytes(sig[i + 2:i + 2 + n], "big"))
        i += 2 + n
    return out


class Phone:
    def __init__(self, client, tmp):
        self.client, self.tmp = client, Path(tmp)
        self.tmp.mkdir(parents=True, exist_ok=True)
        self.key = self.tmp / "account.pem"
        ossl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.key))
        spki = subprocess.run(["openssl", "ec", "-in", str(self.key), "-pubout", "-outform", "DER"],
                              check=True, capture_output=True).stdout
        point = spki[-64:]
        self.jwk = {"kty": "EC", "crv": "P-256", "x": _b64u(point[:32]), "y": _b64u(point[32:])}
        self.kid = None
        self.device_key = self.tmp / "device.pem"
        ossl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.device_key))

    def nonce(self):
        response = self.client.head("/acme/new-nonce")
        assert response.status_code == 200
        return response.headers["replay-nonce"]

    def post(self, path, payload, *, nonce=None, url=None, sign_with=None):
        return self.client.post(path, content=self.jws(path, payload, nonce=nonce, url=url, sign_with=sign_with),
                                headers={"Content-Type": "application/jose+json"})

    def jws(self, path, payload, *, nonce=None, url=None, sign_with=None):
        protected = {"alg": "ES256", "nonce": nonce or self.nonce(), "url": url or ACME_BASE + path}
        if self.kid:
            protected["kid"] = self.kid
        else:
            protected["jwk"] = self.jwk
        p64 = _b64u(json.dumps(protected).encode())
        body64 = "" if payload is None else _b64u(json.dumps(payload).encode())
        der = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(sign_with or self.key)],
                             input=(p64 + "." + body64).encode(), check=True, capture_output=True).stdout
        r, s = _der_ints(der)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return json.dumps({"protected": p64, "payload": body64, "signature": _b64u(sig)})

    def csr(self, cn):
        return subprocess.run(["openssl", "req", "-new", "-key", str(self.device_key), "-subj", "/CN=" + cn, "-outform", "DER",
                               "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=clientAuth"],
                              check=True, capture_output=True).stdout

    def enrol(self, code, cn):
        """The whole exchange; returns (final response, certificate chain PEM or None)."""
        directory = self.client.get("/acme/directory").json()
        assert directory["newOrder"] == ACME_BASE + "/acme/new-order"
        response = self.post("/acme/new-account", {"termsOfServiceAgreed": True})
        assert response.status_code == 201, response.text
        self.kid = response.headers["location"]
        # RFC 8555: the account object carries its "orders" URL, and the account can be read back.
        assert response.json() == {"status": "valid", "orders": self.kid + "/orders"}
        account = self.post(self.kid.removeprefix(ACME_BASE), None)
        assert account.status_code == 200 and account.json()["orders"] == self.kid + "/orders"
        assert self.post(self.kid.removeprefix(ACME_BASE) + "/orders", None).json() == {"orders": []}
        response = self.post("/acme/new-order", {"identifiers": [{"type": "permanent-identifier", "value": code}]})
        if response.status_code != 201:
            return response, None
        order_url, order = response.headers["location"], response.json()
        authz = self.post(order["authorizations"][0].removeprefix(ACME_BASE), None).json()
        challenge = authz["challenges"][0]
        assert challenge["type"] == "device-attest-01"
        response = self.post(challenge["url"].removeprefix(ACME_BASE), {})
        assert response.json()["status"] == "valid", response.text
        response = self.post(order["finalize"].removeprefix(ACME_BASE), {"csr": _b64u(self.csr(cn))})
        if response.status_code != 200:
            return response, None
        assert self.post(order_url.removeprefix(ACME_BASE), None).json()["status"] == "valid"
        chain = self.post(response.json()["certificate"].removeprefix(ACME_BASE), None)
        assert chain.headers["content-type"].startswith("application/pem-certificate-chain")
        return response, chain.text


def fingerprint(chain):
    leaf = chain.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
    der = subprocess.run(["openssl", "x509", "-outform", "DER"], input=leaf.encode(), check=True, capture_output=True).stdout
    return hashlib.sha256(der).hexdigest()


def bound_download(client):
    response = client.post("/api/clients/alice/relay.mobileconfig", headers=H)
    assert response.status_code == 200, response.text
    profile = plistlib.loads(response.content)
    identity, payload = profile["PayloadContent"]
    entry = payload["Relays"][0]
    assert identity["PayloadType"] == "com.apple.security.acme" and identity["HardwareBound"] is True
    assert identity["DirectoryURL"] == ACME_BASE + "/acme/directory"
    assert entry["PayloadCertificateUUID"] == identity["PayloadUUID"]
    device = entry["AdditionalHTTPHeaderFields"]["Authorization"].removeprefix("Bearer device:")
    return profile, identity["ClientIdentifier"], device


def urlsplit_path(url):
    from urllib.parse import urlsplit
    return urlsplit(url).path


# -- one number of configs per client: relay devices and Xray keys together (2.11) ------------
class FakePanel:
    """3x-ui's client API as xray.py uses it (shapes verified against 3x-ui 3.11)."""
    def __init__(self):
        self.clients, self.xray_state, self.restarts = {}, "running", 0
        self.on = {}            # email: the inbounds its key is on
        self.inbounds = [{"id": 1, "remark": "reality", "port": 8445, "protocol": "vless", "tag": "in-8445", "network": "tcp",
                          "security": "reality", "enable": True, "tlsFlowCapable": True}]
        self.template = {}

    def __call__(self, method, path, body=None, form=None, host=None):
        from urllib.parse import unquote
        if method == "GET" and path == "panel/api/server/status":       # trimmed; 3.11 answers this to GET only
            return {"xray": {"state": self.xray_state, "errorMsg": "", "version": "26.10.21"}, "panelVersion": "3.11.0"}
        if method == "POST" and path == "panel/api/server/restartXrayService":
            self.restarts += 1
            return None
        if path == "panel/api/inbounds/options":
            return [dict(row) for row in self.inbounds]
        if path == "panel/api/server/scanRealityTargets":
            return [{"target": "bad.example:443", "host": "bad.example", "feasible": False},
                    {"target": "site.example:443", "host": "site.example", "feasible": True}]
        if path == "panel/api/server/getNewX25519Cert":
            return {"privateKey": "private", "publicKey": "public"}
        if path == "panel/api/inbounds/add":
            stream = json.loads(body["streamSettings"])
            row = {"id": len(self.inbounds) + 1, "remark": body["remark"], "port": body["port"], "protocol": body["protocol"],
                   "tag": f"in-{body['port']}-{stream['network']}", "network": stream["network"], "security": stream["security"],
                   "enable": True, "tlsFlowCapable": stream["network"] == "tcp", "stream": stream}
            self.inbounds.append(row)
            return dict(row)
        if path == "panel/api/xray/":
            return json.dumps({"xraySetting": self.template})
        if path == "panel/api/xray/update":
            self.template = json.loads(form["xraySetting"])
            return None
        if path == "panel/api/clients/list":
            return [{"client": dict(c), "inboundIds": list(self.on.get(email, [1]))} for email, c in self.clients.items()]
        if path == "panel/api/clients/add":
            self.clients[body["client"]["email"]] = dict(body["client"])
            self.on[body["client"]["email"]] = list(body["inboundIds"])
            return None
        if path.startswith("panel/api/clients/del/"):
            del self.clients[unquote(path.rsplit("/", 1)[1])]
            return None
        if path.startswith("panel/api/clients/links/"):
            email = unquote(path.rsplit("/", 1)[1])
            schemes = {"vless": "vless", "hysteria": "hysteria2"}
            return [f"{schemes[row['protocol']]}://uuid-{email}@{host}:{row['port']}?security={row['security']}#{email}"
                    for row in self.inbounds if row["id"] in self.on.get(email, [1])]
        if path.endswith(("/attach", "/detach")):
            email = unquote(path.split("/")[-2])
            on = self.on.setdefault(email, [1])
            self.on[email] = on + body["inboundIds"] if path.endswith("/attach") else [i for i in on if i not in body["inboundIds"]]
            return None
        if path.startswith("panel/api/clients/get/"):
            return {"client": dict(self.clients[unquote(path.rsplit("/", 1)[1])])}
        if path.startswith("panel/api/clients/update/"):
            self.clients[unquote(path.rsplit("/", 1)[1])].update(body)
            return None
        raise AssertionError(path)


def press(data, sender=1001, username="Alice_TG", date=None, message_id=None):
    """A press on a button of the chat's current menu (or of the message given)."""
    if message_id is None:
        row = db.one("SELECT message_id FROM telegram_screens WHERE chat_id = ?", (sender,))
        message_id = row["message_id"] if row else 7
    return {"id": "cb-" + data, "data": data, "from": {"id": sender, "username": username, "first_name": "Alice"},
            "message": {"message_id": message_id, "date": date or int(time.time()), "chat": {"id": sender, "type": "private"}}}
