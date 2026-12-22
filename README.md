# Access server

A self-hosted server that gives people access to your network and the internet.
It runs in Docker and offers three ways to connect, all managed in one web UI:

| | For | Reaches |
|---|---|---|
| **OpenVPN** | any device | internet, and your LAN with full access |
| **Apple Network Relay** | iPhone and iPad (iOS 17+), Mac (macOS 14+), with no app to install | internet, and your LAN with full access |
| **Xray** (3x-ui) | Happ, INCY and v2RayTun on every device | internet, and your LAN with full access |

## Features

* **One list of clients.** A client is one person with one set of rights for all
  three ways. Suspending or revoking a client closes all of them.
* **Full access or guest.** A guest gets the internet, but nothing in your LAN.
* **Telegram bot** (in Russian). People get their own profiles, add devices and
  remove them. Admins that you choose can add users there.
* **One-time links** by email or messenger, for people who do not use the bot.
* **Web UI** for administrators: who is online, traffic and session history,
  logs, certificates, settings and an audit log.
* **Security.** Two-factor codes for OpenVPN, relay profiles that work on one
  device only, admin pages open to trusted networks only, and no access to the
  Docker socket.
* **Daily backups**, encrypted if you set a key.

## Quick start

You need a Linux host with Docker Compose, Python 3 and IPv4 forwarding
(`net.ipv4.ip_forward=1`).

```shell
git clone https://github.com/dkagramanyan/openvpn-server
cd openvpn-server
cp .env.example .env             # set the admin password and your public host name
python3 scripts/setup-env.py     # creates data/ and the database passwords
docker compose up -d --build
```

1. Open `http://<server-ip>:8080` and sign in as `admin`. If you set no
   password, `docker compose logs web` shows a random one.
2. Check the public address in **Settings** and on the **OpenVPN** page.
3. Forward ports `1197/udp` and `1196/tcp` on your router to this server. If the
   host has a firewall, open them there too.
4. Create the first client in **Clients**.

Do not forward port 8080. To open the UI or the one-time links from outside, put
an HTTPS reverse proxy in front ([how](docs/guide.md#how-the-pieces-fit)) and set
`OVPN_UI_SECURE_COOKIES=true` in `.env`.

The other parts are optional: [Apple relay](docs/guide.md#apple-network-relay),
[Xray](docs/guide.md#xray-3x-ui), [Telegram bot](docs/guide.md#telegram-bot) and
[email](docs/guide.md#email).

## Updating

```shell
git pull
python3 scripts/setup-env.py
docker compose up -d --build --remove-orphans
```

Read the [changelog](CHANGELOG.md) first. A server older than 4.1 needs
[extra steps](docs/guide.md#upgrading-to-50).

## How it is built

| Service | What it does |
|---|---|
| `openvpn` | OpenVPN 2.7 and the firewall rules |
| `web` | the web UI, the API and the Telegram bot (Python, FastAPI) |
| `apple-relay` | the relay over HTTP/3 and HTTP/2 (Go) |
| `relay-policy` | tells the relay who may go where |
| `relay-cert`, `profile-signer` | the relay's certificate, and signed profiles |
| `xui` | Xray with the 3x-ui panel |
| `postgres` | accounts, settings, sessions and traffic |

The code is in `services/`. The server's own state (keys, profiles,
configuration, backups) is in `data/`, which is not in Git.

## More

* [Guide](docs/guide.md): every setting, [network and
  firewall](docs/guide.md#host-networking), [backup and
  restore](docs/guide.md#backup), [security
  notes](docs/guide.md#security-notes), troubleshooting and
  [tests](docs/guide.md#development)
* [Changelog](CHANGELOG.md)

Originally based on
[d3vilh/openvpn-server](https://github.com/d3vilh/openvpn-server).
[MIT license](LICENSE).
