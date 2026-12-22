# Access server

This is an access server that runs in Docker. It has OpenVPN, Apple Network
Relay and Xray (3x-ui), a web UI for administrators, live status, traffic
statistics and a Telegram bot. Clients use the bot to get and manage their own
access. Clients have no website. They use the bot, or one-time links that an
administrator sends by email.

* **OpenVPN 2.7.10** and **easy-rsa 3.2.7**, built on Alpine 3.25 from the
  signed upstream release tarballs.
* **Apple Network Relay** (`services/relay/`): the relay built into iOS/iPadOS
  17+ and macOS 14+. Each client gets it as a `.mobileconfig` profile next to
  the `.ovpn` profile. The relay uses the same clients, the same roles and the
  same revocation.
* **Web UI** (`services/web/`): an overview of the services and of what needs
  attention, traffic statistics, traffic history per client, and sessions with
  device, protocol and ending. It also covers the certificate lifecycle, static
  IPs, TOTP two-factor authentication, relay activity, config editors, a log
  viewer, an audit log and daily backups (encryption is optional). The UI has
  no JavaScript dependencies. It has a light and a dark theme.
* **Telegram bot** and **email**: clients get their profiles from the bot. An
  administrator can send one-time links to any email address. The bot and the
  event log report the first use of every key.
* **Guests** get the internet through your network and its filtering, but no
  LAN.
* **Security**: unprivileged containers (only OpenVPN has `NET_ADMIN`), the
  management interface on `127.0.0.1` behind a generated password,
  `tls-crypt`, TLS 1.2+ with a pinned cipher list, EC certificates, automatic
  CRL renewal, strict forwarding rules and no Docker socket anywhere. See
  [Security notes](#security-notes).

PostgreSQL 18 holds the state (accounts, settings, sessions, traffic, audit
log). The PKI, the profiles and the configuration are in `data/` (see
[Layout](#layout)). The project was originally based on
[d3vilh/openvpn-server](https://github.com/d3vilh/openvpn-server).

## Quick start

```shell
git clone https://github.com/dkagramanyan/openvpn-server
cd openvpn-server
cp .env.example .env        # set the admin password and your public host name
python3 scripts/setup-env.py   # data/, its configuration and the PostgreSQL passwords
docker compose up -d --build
```

On the first start, the server creates the CA, the server certificate, the
tls-crypt key and the CRL in `data/pki/`. Then use these addresses:

| | Address |
|---|---|
| Web UI, on the server | **http://localhost:8080** |
| Web UI, from another machine | `http://<server-ip>:8080` |
| VPN endpoint | `<server-ip>:1197/udp`, falling back to `1196/tcp` (the `local` lines of `data/server.conf`) |

Sign in as `admin` with the password from `.env`. If that password is empty,
the UI makes a random one and prints it once in `docker compose logs web`. Open
**Settings → Public addresses** and the settings on the **OpenVPN** page, and
check the public addresses. Then create clients in **Clients**.

All containers use host networking, so the host firewall applies to these
ports. See [Host networking](#host-networking). If the UI is reachable from
outside a LAN, put it behind an HTTPS reverse proxy and set
`OVPN_UI_SECURE_COOKIES=true`.

## How the pieces fit

```
                 ┌───────────── reverse proxy (Zoraxy, nginx, Caddy …) ──────────────┐
 browser ─ 443 ► │ access.<domain> → UI :8080 (anyone; the UI decides what answers)  │
                 └───────────────────────────────────────────────────────────────────┘
 iPhone ── 8443 tcp/udp ──────────► this server: apple-relay (own certificate)
 VPN client ── 1197/udp, 1196/tcp ► this server: openvpn · web :8080
                                    relay-policy :8447 · postgres :5433 · profile-signer :8085 (loopback)
```

* **openvpn**: the VPN and its firewall (`services/openvpn/`).
* **web**: the administrators' web UI, the API, the one-time links and the
  Telegram bot (FastAPI, `services/web/`).
* **apple-relay**: a CONNECT / CONNECT-UDP relay over HTTP/3 and HTTP/2 (Go,
  `services/relay/`).
* **relay-policy**: answers the relay's question "may this credential go
  there?". It uses a read-only database login, so relay access keeps working
  while the UI restarts.
* **relay-cert**: issues and renews the relay's certificate (lego, DNS
  challenge).
* **profile-signer**: signs relay profiles with that certificate, on loopback.
  It signs nothing until relay-cert has the certificate.
* **postgres**: the UI's database, on `127.0.0.1:5433` only.

Any reverse proxy with TLS can sit in front of the UI. One hostname open to the
internet is enough: `access.<domain>`. It is the website hostname and the value
of `OVPN_PROFILE_BASE_URL` in `.env`. For a request that came through the
proxy, the UI decides what answers:

* From anywhere: the one-time links (`/p/`), the clients' Xray links (`/s/`)
  and device enrolment (`/acme/`).
* From the **trusted networks** only (Settings → Network, e.g. your LAN and the
  VPN subnet): the administrators' UI, its API and the
  [3x-ui panel](#xray-3x-ui) at its path. From other addresses they return 404.
  This includes sign-in, and it applies even to a browser that holds an
  administrator cookie.

The UI takes the client's address from the proxy's `X-Forwarded-For` header.
Thus, put the proxy's own source address, and only that one, in **Settings →
Reverse proxy → Proxy addresses**. A request with forwarding headers from any
other address gets only the links. So set both lists first, on the LAN at
`http://<this server>:8080`. Never forward port 8080 on the router. The UI does
not restrict requests that go straight to that port (LAN, VPN).

A separate hostname for the links also works. Make the proxy add the header
`X-OpenVPN-Portal-Only: 1` for that hostname. The UI then answers only `/p/`,
`/s/` and `/acme/` there, for everyone.

## Guests: internet, no LAN

A client has **full access** (internet, LAN, this server) or is a **guest**. A
guest gets the internet through this server, over OpenVPN or the Apple relay, so
whatever your LAN router does to the traffic of this server (podkop or
other filtering, its DNS) also applies to guests. A guest reaches nothing of
your own network: no LAN, none of your websites, no administrator page.

| | OpenVPN | Apple relay |
|---|---|---|
| Full access | everything: internet, LAN, this server | everything: internet and LAN |
| Guest | internet and the pushed DNS servers | internet |

`services/openvpn/bin/guest-portal.sh` enforces these rules:

* **OpenVPN guests** (`10.8.0.128/25`): the firewall allows the pushed DNS
  servers and drops everything local. It drops private ranges (`10/8`,
  `172.16/12`, `192.168/16`, `100.64/10`, link-local), the networks of this
  host's interfaces, the routes pushed in `server.conf`, other VPN clients,
  ping, and this host itself. All other traffic goes out to the internet.
* **Relay guests**: the relay resolves every destination with its DNS servers
  (Relay → Settings → Relay network). It allows the destination unless it is
  local: private ranges, `100.64/10`, the relay host's own networks and the
  networks in **Networks guests cannot reach**. Until you change that list,
  it is the routes in OpenVPN → Settings.
* **Your public address**: a device inside your network that opens your public
  hostname reaches the reverse proxy through your router (hairpin NAT). The
  request then comes from the router's address. Keep that address out of the
  trusted networks, or guests count as trusted. In the router's local DNS,
  point the hostname at this server, so that LAN and VPN devices arrive from
  their own addresses.

Access is one rule per client. You set it in this UI, and it applies to
OpenVPN and the relay alike. A guest reaches the same things either way. A
revoked or expired certificate closes both.

A change between guest and full access applies at once. Connected OpenVPN devices are reconnected and get an
address from the other range. The relay follows within seconds. You do not
have to issue either profile again. Two rules apply to OpenVPN only, because
the relay has no place for them: the 2FA code and the custom rules in
`fw-rules.sh`.

## Network settings

One form keeps the network settings. Its parts are on three pages:

* **Settings → Public addresses**: the domain and the website hostname
  (`access.<domain>`). An empty field uses the value shown in grey.
* **OpenVPN → Settings**: the address and ports in VPN profiles (empty: the
  domain), and the VPN network: the VPN subnet, the guest subnet, the client
  pool, the DNS servers and the pushed routes.
* **Relay → Settings**: the address and port in relay profiles (empty: the
  domain), the relay network (its DNS servers, the networks guests cannot
  reach and the phone DNS switch), and the profiles: whether the UI offers
  them, one device per profile, the configs per client and when unused
  devices go.
* **Settings → Reverse proxy**: the source addresses of the proxy (trusted for
  `X-Forwarded-For`), and the trusted networks that reach the admin pages and
  the 3x-ui panel through the proxy. **Detect addresses** suggests the proxy's
  address from the connection and from DNS. It fills only an empty field.

**Save** writes `data/config/network/settings.conf` (mode 0600, not in Git)
and the network lines of `server.conf`. **Save and restart VPN** applies them.
You set the routes of the reverse proxy in the proxy itself (see
[How the pieces fit](#how-the-pieces-fit)).

## Apple Network Relay

Every client has an **Apple relay** download next to its OpenVPN download. It
is in the client list, on the client page, in one-time links and in the
Telegram bot. The `.mobileconfig` file holds the `com.apple.relay.managed`
payload (iOS/iPadOS 17+, macOS 14+) with the relay URL and a personal bearer
credential. Install it in Settings → General → VPN & Device Management (iOS)
or in System Settings → Device Management (macOS). See
[Apple's guide](https://support.apple.com/102400). Apple marks the payload as
deprecated from OS 27 on, in favour of declarative device management.

Setup:

1. The relay's certificate and ports: see
   [HTTP/3 and HTTP/2 straight to this server](#http3-and-http2-straight-to-this-server).
2. In **Relay → Settings**, set the relay URL (e.g.
   `https://relay.example.com:8443`), turn on **Offer Apple relay profiles** and
   save.
3. **Profile signing** works by itself. The `profile-signer` service signs
   with the certificate that relay-cert puts in `data/relay-tls/`. The UI calls
   the service at `http://127.0.0.1:8085/internal/relay-sign` with
   `RELAY_PROFILE_SIGNING_TOKEN`, which `scripts/setup-env.py` makes.

   For one-device profiles, set `OVPN_PROFILE_BASE_URL` in `.env`. **Relay →
   Profile signing** shows whether signing is ready. A URL saved there
   overrides the environment until you choose **Use environment**. Downloads
   are signed by default (`OVPN_RELAY_REQUIRE_SIGNED=true`). Without a working
   signer, downloads fail and do not fall back to unsigned files. The UI
   accepts a signer URL with `http://` on loopback only.

How it behaves:

* **Credentials**: each client has one credential, and every download reuses
  it (unless profiles are bound to one device, see below). **Revoke relay
  access** on the client page makes installed profiles invalid and does not
  touch OpenVPN. Certificate revocation, expiry and deletion also end relay
  access. A renewal through the UI keeps the credential.
* **Destinations**: with full access, everything except loopback, link-local,
  multicast and unspecified addresses. The relay resolves names itself and
  connects only to the addresses it checked (no DNS rebinding). For guests, see
  above.
* **Live checks**: the relay authorizes open flows again every 5 seconds, so
  a role change, a revocation or a relay switch-off takes effect within about 9
  seconds. Authorization results stay in the cache for at most 1 second. When
  the policy service is unreachable, new requests get a 503 that the client can
  retry, and nothing fails open.
* **Limits**: 2048 flows in total and 512 per client, and 128 HTTP/2
  connections with 512 streams each. A profile sends every connection of the
  device through the relay, and the devices of one client share the limit. The
  settings are `APPLE_RELAY_*` in `.env.example`. A value set in your `.env`
  wins over a new default. HTTP/2 pings an idle connection after 10 s and drops
  it if there is no answer 5 s later.
* **Names**: the relay resolves names with this server's DNS. Connections that
  ask for the same name at the same time share one answer, and the relay reuses
  it for 20 seconds.
* **IPv6 addresses**: a guest has no IPv6, and this server may have no IPv6
  route. Apps that resolve names themselves open TCP connections to IPv6
  addresses that the relay cannot use. The relay carries such a connection to
  the server name in its TLS hello instead, by the rules for a connection to
  that name. The Relay page shows it with `sni=<name>`. Without such a name,
  the relay closes the connection. This applies to ports where TLS comes first
  (443, 465, 853, 993, 995, 5223, 8443). The relay refuses UDP, and TCP to any
  other port, at such an address at once ("no route").
* **DNS**: the relay asks its DNS servers (**Relay → Settings → Relay
  network**) in their order. When a server gives no answer within 2 seconds,
  or answers with an error, the relay asks the next one. A server that gave
  no answer 3 times in a row is asked last for the next 30 seconds. Names
  looked up at the same moment count once. "No such name" is an answer: the
  next server is not asked. The relay asks again after 1 second when a query
  gets no answer.
  Until you change the list there, these are the DNS servers of OpenVPN
  (**OpenVPN → VPN network**), so the relay asks what an OpenVPN phone asks.
  With an empty list, it asks this server's resolver (the first `nameserver` in
  `/etc/resolv.conf`). This applies to the
  relay's own lookups for a connection by name and to DNS over HTTPS. The relay does not read this
  server's `/etc/hosts` for them, except with an empty list or for a name
  without a dot. DNS to port 53 at any address (8.8.8.8, an IPv6
  server, a name), over UDP or TCP, goes to the first server in that order.
  The relay does not try the next one for it: an app sends its query again
  itself. This applies to guests too. An app that
  asks a public DNS server gets the same answers as on the VPN. It shows as
  `dns=local`.
* **The phone's own DNS** (**Relay → Settings → Relay network → Phones look
  up names through the relay**): without it, a phone may resolve a name with
  the network's DNS before it relays the connection. Apple does not document
  when it does. On another Wi-Fi or on mobile data, a network that refuses
  or redirects a name thus breaks the connection before the relay sees it.
  With the switch on, the phone does not look names up for its apps. It gives
  an app a made-up address and sends the relay the name, and the relay asks its
  DNS servers. The made-up addresses are in `192.0.2.0/24` and `2001:db8::/32`,
  two ranges for documentation where nothing real is
  (`SyntheticDNSAnswerIPv4Prefix`, `SyntheticDNSAnswerIPv6Prefix`). Do not use
  either range in your network. Until the relay settings are saved once,
  `APPLE_RELAY_DNS=1` in `.env` turns the switch on. The profile takes the
  relay's own name, and no other, off the relay (`ExcludedFQDNs`, iOS 18.4 or
  macOS 15.4 and later). The phone looks that name up with the network's DNS.
  Some lookups of the system itself may also go there.

  Some apps open their own sockets (Instagram, Facebook), and the relay gets the
  made-up address from them. It then connects to the server name in the app's
  TLS hello, on any port, and waits up to 5 seconds for it. The Relay page shows
  `sni=<name>`. The relay refuses UDP to a made-up address at once, and the app
  goes to TCP. An app that opens its own sockets without TLS (some SSH apps) cannot
  reach a server by name: enter its IP address in the app, or make the profile
  with the switch off.

  Apple does not list these two keys in its profile reference, so an iOS update may
  change them. They work on an iPhone, on Wi-Fi and on mobile data. They are not
  tested on a Mac. Installed profiles do not change: download a new one.

  Profiles made with the switch on by versions 2.13.6 to 5.8.1 carry DNS settings
  instead (`com.apple.dnsSettings.managed`, DNS over HTTPS at
  `<relay URL>/dns-query/<credential>`). On an iPhone this stopped the relay.
  Replace such a profile, or choose **Automatic** on the iPhone in Settings >
  General > VPN & Device Management > DNS. The relay still answers these queries;
  `/metrics` counts them (`relay_doh_queries_total`, `..._failures_total`,
  `..._denied_total`).
* **IPv4 addresses on 443**: on a relay phone with the carrier's DNS, apps
  that resolve names themselves connect to the real address of a server. A VPN
  phone gets the router's FakeIP and the router's route for the name instead.
  The relay answers a TCP connection to such an address at once. If the TLS
  server name of the connection resolves here into the router's range
  (`APPLE_RELAY_UDP_REFUSED`), the connection goes by that name
  (`sni=<name>`). Otherwise it goes to the address as asked. A server that
  speaks first waits 1 second.

  The relay holds QUIC to such an address until it reads the server name in
  the first packets. It refuses a name in the router's range in the same way
  as UDP to that range (`udp_unavailable`, `sni=<name>`). The app then goes to
  TCP. With `APPLE_RELAY_UDP_REFUSED=off`, none of this applies.
* **The relay is a proxy, not an IP VPN**: it carries TCP and UDP to named
  destinations. It has no ping, no Bonjour and no VPN address.

A relay session is the connections from one profile, merged until five
minutes pass without one. Relay sessions, relay traffic and the relay's
connection log are on the **Clients** and **Sessions** pages, next to the
OpenVPN data (see *Web UI*). The **Relay** page shows the service: its state,
the open listeners, the limits, its settings, profile signing, the open
connections and the recent events (the reason for every refusal or failure)
and its log. The relay's own status endpoint (`127.0.0.1:8446`: `/readyz`,
`/metrics`, `/status`, `/log`) stays on loopback. Never publish it.

When the policy refuses a relay profile, it tells the relay why: unknown
profile, wrong profile secret, profile older than the certificate,
certificate expired or revoked, suspended, relay profiles off, unknown
device, device removed, no device certificate or other device certificate.
It names the client only when this server knows the credential. The reason
shows on the Relay page and in the relay's log line, and the refusal joins
*Rejected connections* (Overview and the client's page) as `relay: <reason>`.
A request with no credential at all (a scanner) is not listed.

If a profile installs but nothing connects, run these commands:

```shell
docker compose ps apple-relay relay-policy
docker compose logs --tail=50 apple-relay relay-policy
docker compose exec -T apple-relay wget -qO- http://127.0.0.1:8446/readyz
```

**When something loads badly through the relay**, run
`scripts/relay-capture.sh [10m]`. It writes one file
(`relay-capture-<UTC time>.txt`) to read or to send. The file has the
versions, the relay's counters, the relay's log for that long and the host's
network facts. It has no secrets, but it has client names, destinations and
client addresses.

For a complete log, turn on **complete log** in the Logs card of the Relay
page. It takes effect at once, with no restart, and stays on after a relay
restart until you turn it off. The log then has no cap on lines per second.
It also gets a progress line for every open HTTP/3 connection every 10 s, and
a line for every DNS-over-HTTPS query of the phones, refused ones too. The
log has two kinds of JSON lines:

* `relay {...}`: one line per finished flow. Beyond target, reason and byte
  counts, it has these fields:
  * `conn`: the client connection that carried the flow. `remote`: the
    client's address.
  * `dns_ms`, `connect_ms`, and `hello_ms` (the wait for the client's TLS
    hello, for flows to an address).
  * `first_byte_ms`: the destination's first byte. If it is absent, the
    destination never answered.
  * `up_last_ms` / `down_last_ms`: the last byte passed on each way.
  * `bytes_down`: what the destination sent. `down_sent`: what the client's
    stream took of it.
  * `down_wait_ms` / `up_wait_ms`: the time spent writing towards the client /
    the destination.
  * `closed_by` (`client`, `target`, `relay`) and `close` (`eof`, `reset`,
    `cancel`, `timeout`, `idle`, `policy`, `shutdown`, `error`): who ended the
    flow first, and how.
  * `tls`: the client's ClientHello as it passed (`sni`, `alpn`, `early_data`,
    `psk`, `ech`, `len`). `tls_server`: the destination's first bytes after it
    (`handshake`, `alert:<description>`, `other`, `none`).
  * UDP flows count `dgrams_up` / `dgrams_down`, the largest each way, and
    `dgram_drops` (larger than the path takes, either way).
* `relay conn {...}`: one line per client connection (HTTP/3: a QUIC
  connection, HTTP/2: a TCP connection). The lines are:
  * `open`: ALPN, TLS resumption, handshake time.
  * `close`: the reason (`peer_closed`, `peer_error`, `peer_reset`,
    `idle_timeout`, `ping_timeout`, `handshake_timeout`, `stateless_reset`,
    `shutdown`, ..., with QUIC's error code), the flows and bytes carried, and
    the path to the client. The path has `rtt_ms`, `min_rtt_ms`, packets
    `sent` / `lost` / `lost_pct`, `mtu` and `cwnd`. For QUIC it also has
    `mtu_changes`, `congestion`, `pto`, `paths`, and `sent_large` /
    `lost_large`: the packets above 1252 bytes among those sent and lost.
  * `failed`: a handshake that did not complete. For HTTP/2, `error` says
    what TLS reported.
  * `path`: the client's address changed.
  * `stalled` (QUIC): what was sent has no acknowledgement for over 3 s. On
    later lines, `stall_ms` is the longest such time.
  * `progress`, with the complete log on.

How to read it:

* The phone did not get the bytes when `down_sent` is below `bytes_down`, or
  when `down_wait_ms` is large (its stream stopped taking data).
* If the two are equal, look at the connection's line. Loss, `pto`, or a
  `close` of `idle_timeout` / `ping_timeout` (sent, never acknowledged) there
  also mean that the phone did not get the bytes.
* A destination that never answered has no `first_byte_ms`.
* `closed_by` names who gave up.
* On HTTP/3, a path that drops packets by size shows `lost_large` close to
  `lost` (the small packets arrive), an `mtu` above what the path takes, and a
  `stalled` line.
* An operator that limits or drops the relay's UDP loses small and large
  packets alike.
* `failed` lines with `handshake_timeout` and no `open` mean that the first
  full-size packets never arrived.

Settings to check first (the "relay settings" block of the capture shows
them):

* `RELAY_UDP_REFUSED` must be the router's FakeIP range (`198.18.0.0/15`, the
  default). With `off`, the relay does not refuse an app that tries QUIC first
  (Instagram profiles and Reels). The app waits and does not go to TCP. Other
  sites load, but these do not.
* `RELAY_TRANSPORT` should be `http2+http3` (the default). A profile keeps the
  relay addresses it was downloaded with. After you change
  `APPLE_RELAY_TRANSPORT`, run `docker compose up -d apple-relay web` and
  install the profile again on each phone. Before you open the link to a new
  profile, delete the old one on the phone (**Settings → General → VPN &
  Device Management**). While a profile whose device was deleted is active, the
  phone does not reach the server for the new certificate
  (`NSURLErrorDomain -1004`).
* `RELAY_CLIENT_CERTS` must stay `request`. With `off`, the relay refuses
  every one-device profile (`authorization_denied`).

### HTTP/3 and HTTP/2 straight to this server

The relay serves both transports itself, with its own certificate, on one port
number: HTTP/3 on UDP 8443 and HTTP/2 over TLS on TCP 8443. Every relay
profile lists HTTP/3 first and HTTP/2 as the fallback, at the same address
with the same credential. Thus a device uses HTTP/3 and falls back to HTTP/2
when UDP does not get through. Profiles installed before keep working (same
address). A device gets HTTP/3 with a new profile (delete the old one first).
No proxy is in the path of the relay.

1. **The certificate**: the `relay-cert` service issues and renews it. The
   service uses lego (the ACME client) with the DNS challenge at your DNS
   provider, as Zoraxy does for its certificates. Put these lines in `.env`:

   ```shell
   RELAY_CERT_DOMAIN=relay.example.com      # the relay URL's hostname
   ACME_EMAIL=you@example.com
   ACME_DNS_PROVIDER=selectelv2
   SELECTELV2_ACCOUNT_ID=...
   SELECTELV2_PROJECT_ID=...
   SELECTELV2_USERNAME=...
   SELECTELV2_PASSWORD=...
   ```

   Then run `sudo docker compose up -d relay-cert`. Watch
   `sudo docker compose logs -f relay-cert` until it says "handed to the
   relay". The service checks twice a day and renews when a third of the
   lifetime is left. The relay loads the new pair within 30 seconds, without a
   restart. lego's account and certificates are in `data/config/acme/` (part
   of backups).

   For another DNS provider, set `ACME_DNS_PROVIDER` to its lego code and add
   its variables to the `relay-cert` service in `docker-compose.yml`. Without
   `RELAY_CERT_DOMAIN`, the service stays idle. You can then fill
   `data/relay-tls/` by hand (`fullchain.pem`, `privkey.pem`, owned by UID
   65532, mode 0600).
2. **The router**: forward **TCP and UDP 8443** to this server. The relay URL
   does not change.
3. **This host**: QUIC wants larger socket buffers than Linux allows by
   default. Run
   `sudo sysctl -w net.core.rmem_max=7500000 net.core.wmem_max=7500000` and
   put the same two lines in `/etc/sysctl.d/`. A host firewall must let in TCP
   and UDP 8443.

**Packet size on HTTP/3.** The relay's QUIC packets to a device start at 1280
bytes of UDP payload. That is an IPv4 packet of 1308 bytes, or 1328 bytes as
IPv6 for a phone behind the NAT64 of its carrier. Path MTU discovery raises
the size with probe packets, to at most 1452.

Some paths take less than the
starting size and send no ICMP message about it. Such a path carries only the
small packets: the handshake fails, and the device uses HTTP/2 (TCP, where the
device names its segment size). Nothing lowers the size again while the device
keeps its address. Thus, if a path gets smaller under an open connection, its
larger answers stall (quic-go has no black-hole detection). The log shows both
cases: the connection's `mtu`, `lost` and `pto`, and flows whose `bytes_down`
stay above `down_sent`.

Two settings in `.env` control the size. Both are empty by default:

* `APPLE_RELAY_QUIC_INITIAL_PACKET` (1200-1452) is the starting size. 1200
  fits every path that QUIC can use at all. The cost: UDP flows cannot carry a
  1200-byte QUIC packet of an app until discovery has raised the size.
* `APPLE_RELAY_QUIC_MAX_PACKET` turns discovery off and keeps the packets at
  one size. That size is the starting size, or this value when no starting
  size is set, e.g. `1280`. Compared with 1452, this gives about a tenth more
  packets, and no dependence on the path staying as large as it was.

The **Relay** page shows which listeners are open, and the names and days left
of the certificate. Every relay session shows `h3` or `h2`.
`APPLE_RELAY_TRANSPORT=http2` or `http3` serves one transport only.
`APPLE_RELAY_HTTP2_TLS_BIND=off` turns HTTP/2 off (HTTP/3 only). Profiles that
know only HTTP/2 then stop working. The switch **Phones look up names through the relay** changes
new profiles only (see "The phone's own DNS" above).

### One device per profile

The setting **Relay → Settings → Profiles → One device per profile** makes every relay download a new *device* (client page, one-time link,
email, Telegram bot). A copy of the file then works nowhere else:

* The profile carries an ACME payload (`com.apple.security.acme`) with a
  one-time code and `HardwareBound`. While the profile installs, the device
  makes its own key in the Secure Enclave. It then fetches a certificate from
  this server at `<link address>/acme/` (`OVPN_PROFILE_BASE_URL`). The reverse
  proxy sends that path here from anywhere. The relay payload logs in with
  that identity (`PayloadCertificateUUID`) and the credential `device:<id>`.
* One code gives one certificate. If a second device installs the same file,
  the server refuses it, and iOS installs nothing of the profile
  ("forbidden"). If the same device asks again (a dropped connection), it gets
  the same certificate.
* The relay asks every direct TLS connection (HTTP/2 and HTTP/3) for a client
  certificate. It gives the SHA-256 of that certificate to the policy service.
  The policy service accepts `device:<id>` only with the certificate of that
  device, so the header, copied out of the file, opens nothing.
* Each device takes one of the client's configs (*Configs per client*, 2 by
  default, shared with Xray keys). When none is left, the server refuses a
  download or an install with a message to ask the administrator. A profile
  that is not installed within 7 days expires.
* The client page lists the devices (installed, waiting, revoked) and when
  each was last seen. **Remove** stops one device. A new profile on the same
  phone takes a new slot, so remove the old device, and delete its profile on
  the phone before you open the new link. **Revoke relay access**
  stops all of them.
* **Remove devices not seen for N days** (default 30, 0 = never): every hour,
  the server removes each device that did not use the relay for that long.
  The removal is the same as with **Remove**. For a device that was never seen, the time counts from its
  install. iOS tells the server nothing when a profile is deleted, so "not
  seen" is the only sign. A phone that is switched off for that long is also
  removed. It can download a new profile after its old one is deleted.
* Profiles installed earlier (one shared credential) keep working until you
  **Revoke** them in the same list. A device-bound profile has the same
  identifier as the client's earlier profile, so a phone never has both. iOS
  replaces a profile only when the same certificate signed the new one
  (Apple: "the exact same signing identity"). The relay's certificate signs
  them and changes about every two months, so delete the old profile first.
* The key is made in the device's hardware: a Mac needs Apple silicon or a T2
  chip. The iMac models of 2019 have neither: use OpenVPN there.

This feature is tested on iOS 18.7 (`tests/iphone/`). It needs the relay's
own TLS, which is the only way in. A proxy that ended TLS would pass no device
certificate. When you switch the feature on, the UI first checks that the
signer accepts such profiles and that `<link address>/acme/directory` answers.
`RELAY_CLIENT_CERTS=off` stops the relay from asking for certificates. Bound
profiles then cannot log in.

## Traffic by podkop section

If the LAN router runs [podkop](https://github.com/itdoginfo/podkop) with
`podkop-agent` 0.27 or newer, the UI counts the traffic of each client per
podkop section (youtube, meta, main, ...). It counts OpenVPN and the Apple
relay alike. The result is **Traffic by section** on the Overview page and on
a client's Traffic tab, for the chosen period.

How it works: podkop sends the names of a section to FakeIP addresses
(`198.18.0.0/15`) and its address lists to sing-box. All other traffic leaves
directly. This server knows who opened each connection and how many bytes it
carried. The router knows which section a destination belongs to:

* OpenVPN: the container writes the end of every VPN client's connection, with
  its bytes, to `log/flows.log` (conntrack). The client is the one that had
  that VPN address at the time.
* Apple relay: every finished relay connection is saved with the name the
  device asked for and the address the relay connected to.
* Every 30 s, the UI asks the router about the new destinations. It uses SSH
  with its own key, and that key can run nothing but `podkop-agent sections`.
  The router answers only about the names and addresses in the question.

Setup:

1. On the host of this server, turn on connection accounting. In host network
   mode this is a host setting, like IPv4 forwarding. Run
   `sudo sysctl -w net.netfilter.nf_conntrack_acct=1 net.netfilter.nf_conntrack_timestamp=1`,
   and put `net.netfilter.nf_conntrack_acct = 1` and
   `net.netfilter.nf_conntrack_timestamp = 1` into
   `/etc/sysctl.d/99-openvpn.conf`. The first setting gives the byte counts.
   The second gives the start time of each connection. The start time tells
   apart two clients that had the same VPN address one after the other. While
   accounting is off, the OpenVPN container writes a warning in its log.
2. **Settings → Router**: enter the router's SSH address (`root@192.168.1.1`)
   and click **Save**. The card then shows one command. Paste it once into the
   router's terminal (SSH as root). The command adds the key of this server to
   `/etc/dropbear/authorized_keys` as
   `restrict,command="/usr/bin/podkop-agent --sections-only" ssh-ed25519 AAAA... openvpn-server-sections`.
   This key can run nothing but the section lookup. **Test** shows how many
   sections and address ranges the router reports.

   The key is in
   `config/router/` (not in git, included in backups). From then on, the
   server asks the router by itself, at least every 5 minutes. The card shows
   whether the router answers and the agent's version. The event log records
   when the router stops answering and when it is back.

What the numbers mean:

* **Direct**: traffic that did not go through podkop.
* **Through podkop, section unknown**: traffic through podkop for which the
  router had no section. The card shows the share of such traffic. There are
  three causes:
  * The router had not seen the name. This happens for a connection too short
    for the router's 15-second look at sing-box, to a name nobody else used.
  * The router was rebooted before the answer. After a reboot, the FakeIP
    addresses are handed out again.
  * The router did not answer for an hour.
* The totals per section are kept for good: per hour for 90 days, then per
  day. The domains behind them are kept for **7 days**.
* Not counted: connections that started before accounting was switched on,
  IPv6, and podkop's separate Discord voice ports (these count as direct). LAN
  destinations of full-access OpenVPN clients count as direct.

To switch the counting off, leave the router address empty.

## Sign-in

Only administrators sign in, at `/` on the website hostname. Clients have no
web account. They get their profiles from the Telegram bot (below), from a
one-time link (**Share link**) or by email (**Send by email** on the client
page, or *Отправить ссылки на почту* in the bot). The first start of 3.0
deletes client accounts from earlier versions. Through the reverse proxy,
sign-in answers only the trusted networks. On a link hostname with
`X-OpenVPN-Portal-Only: 1`, nobody can sign in.

## Email

**Settings → Email** holds the SMTP server, port, encryption (STARTTLS, TLS or
none), login and sender. The password is write-only. **Send test message**
checks the settings. **Send by email** on a client page sends one-time links
for the chosen profiles (OpenVPN, Apple relay, Xray). The links are valid for
72 hours by default. While the client has not linked an account, the email
also has a link to the Telegram bot. Each link works once.

## First use of a key

The UI detects the first connection of each key. A key is an OpenVPN
certificate (a renewed certificate is a new key), an Apple relay credential or
device, or an Xray key. The UI writes `key_first_used` to the event log. It
sends no message. It looks every 30 seconds. On the first start of 3.0, the UI
records the keys already in use (and all existing Xray keys) without events.

## Xray (3x-ui)

The `xui` service runs [3x-ui](https://github.com/MHSanaei/3x-ui) (Xray with
a panel) next to OpenVPN and the relay. It is for networks that block
OpenVPN. Every client has **one link** for Happ, INCY or v2RayTun. The app shows
all protocols (inbounds) that are on in 3x-ui, and the person can switch between
them. Each device gets keys of its own.

1. Run `sudo docker compose up -d xui`.
2. In this UI, open the **3x-ui** page and turn on **Offer Xray to clients**. If
   3x-ui has no protocols yet, this adds three with random keys. It takes some
   seconds:

   | Protocol | Port | When |
   | --- | --- | --- |
   | VLESS REALITY | 8445 TCP | The usual choice |
   | VLESS XHTTP | 8448 TCP | The network cuts REALITY over plain TCP |
   | Hysteria2 | 8446 UDP | Weak Wi-Fi and mobile networks |

   When a port is in use on this server, the next free one is taken: the page
   shows the real ports. REALITY needs a website to borrow its TLS handshake
   from. 3x-ui picks the first of its list that this server can use. Hysteria2 uses
   the relay's certificate, so `RELAY_CERT_DOMAIN` must be set and that name must
   point at this server. `relay-cert` keeps a copy for 3x-ui in the volume
   `xui-tls`. Without the certificate only the other two are added, and
   the page says why. When 3x-ui misses one of the three later, the page
   has a button that adds it.
3. On the router, forward the port of each protocol to this server.

**Configure the protocols in the 3x-ui panel** (**Open the 3x-ui panel ↗** on the
page): change, add, delete or switch them off there. Clients get every protocol
that is on and has share links (VLESS, VMess, Trojan, Shadowsocks,
Hysteria2), also those made by hand. Switch off what they must not get. The page
lists them and shows the 3x-ui panel log (start-up lines, Xray warnings and errors, see
*Logs*). The Xray access log stays off.

**The panel** is at `https://<website hostname>/<panel path>/`, for the trusted
networks only (WebSockets included). An administrator who is signed in to this UI
is signed in to the panel too, and signing out here ends both. A new password for this UI also
gives the panel a new random password, which ends all its open sessions. The UI uses
the panel login in `data/xui/openvpn-ui.json`. The first start also prints it once in
`sudo docker compose logs xui`. If you change the login in the panel or turn on its two-factor
login, the panel asks for it again. The panel listens on `XUI_LISTEN` (default
`127.0.0.1`, port `XUI_PORT=2053`). The value `0.0.0.0` also opens it on the LAN. The
first start switches off its subscription server.

The link is `https://.../s/<token>`. A client gets it from **Share link** (profile
*Xray*), by email or from the **Xray** button of the bot: a one-time page shows
it with a button for each app. You see it under **Xray → Show** on the client
page. The keys in it carry the public host of profiles (Settings).

* **Devices.** The app sends an ID of the device (header `X-HWID`) when it loads
  the link. The UI stores only its hash. A new device gets a 3x-ui client of its
  own (`<name>~<suffix>`) on every protocol and takes one of the client's
  configs (below). The app loads the link again every 6 hours, so protocols that
  you add or remove reach the devices by themselves. When all places are taken, the
  app shows a message in place of the servers.
* **Removing a device** ends its keys at once and changes the link. The old link
  adds no devices any more, so a lost phone cannot come back. The devices that
  are left keep the old link. A new device needs the new one.
* **New link** in the same dialog changes the link and removes nothing. Use it when
  the link got into wrong hands.
* An app that sends no device ID (v2rayNG, Streisand, or an app with this
  switched off) gets a message and no keys. For such an app, make a **Single key
  for another app** in the dialog: one device, the first protocol.
* The link does not stop a person from copying a key out of an app to another
  device. Each key belongs to one device in the list, so you see its traffic in
  the panel. End it with **Remove** in this UI. A device that you delete or switch
  off in the panel gets a working key again: to the UI this is lost data.
* Keys issued before 5.9 keep working. They are listed as single keys.
* Clients that this UI makes have the comment `openvpn-ui` in 3x-ui. The UI
  leaves alone the clients that you add in the panel yourself.
* A key ends with its certificate. When you revoke or delete a client, or
  create a client again under its name, the UI removes its 3x-ui client at
  once. An hourly check removes what is left and moves end dates after
  renewals.
* Xray gives only the internet, to full-access clients and guests alike. A
  routing rule (`ruleTag` `openvpn-ui-no-lan`, kept right after 3x-ui's own
  `api` rule) sends private ranges, the pushed routes and every network of
  this host to `blocked`. The same networks are blocked once more in every
  `freedom` outbound (`finalRules`), after Xray has looked a name up. This holds
  for all inbounds of 3x-ui, also the ones you make in the panel by hand. Use
  OpenVPN for the LAN.
* The 3x-ui panel shows the traffic per client. The charts of this UI count
  OpenVPN and the relay.
* `data/xui/` holds the 3x-ui database and the UI's API token and
  panel login (`openvpn-ui.json`). It is part of the backups. To get a new panel login and
  token at the next start, delete `data/xui/openvpn-ui.json`.

## Configs per client

A client has one number of configs, which covers device-bound Apple relay
profiles and Xray keys together. **Configs per client** in Relay → Settings
sets the default (2). The client page has the client's own number
(empty = the default) and lists what is in use. OpenVPN does not count
(`OVPN_MAX_DEVICES` limits its connections).

* A relay profile holds its place from the download on, until it is
  installed, removed, or expires unused after 7 days. An Xray device holds a
  place from the moment its app loads the link, a single key from the moment
  it is issued. Removing a device or a key frees the place.
* When all places are taken, the server refuses a new download, key or
  one-time link. The UI says so. The bot and the one-time page tell the person
  to remove one in the bot's **Мои устройства**. A profile downloaded earlier
  does not install either.
* Relay profiles without device binding (one shared credential) do not count,
  because they are not tied to devices. Revoke them on the client page.
* The single Xray key that a client had before 2.11 stays valid and counts as
  one.

## Telegram bot

Clients get access themselves from a Telegram bot. The bot gives a one-time
link to their OpenVPN profile, their Apple relay profile (when relay profiles
are on) or an Xray key (when Xray is on). It also shows their status and their
devices.

1. Create a bot with [@BotFather](https://t.me/BotFather) (`/newbot`). Paste
   its token in **Settings → Telegram**, or set `OVPN_TELEGRAM_BOT_TOKEN` in
   `.env`. A token saved in the UI wins.

   Send `/start` to the bot from your own account. The bot answers with your Telegram ID. Enter it there as *Your
   chat ID* and press *Send test message*. Access requests from people the bot
   does not know go to that chat. A client who opens the bot for the first
   time, or connects for the first time, sends no message there: the
   Clients page shows it.

   The server needs outgoing HTTPS to `api.telegram.org`
   (`curl -sI https://api.telegram.org`). The bot polls, so no port is opened.
   One token is for one running UI. If a second copy polls the same token,
   both fail with "Conflict".
2. On a client page, open **Telegram** and enter the person's Telegram
   username. Tell the person to open `t.me/<your bot>` and press Start.
3. The first message from that username links its Telegram account to the
   client. From then on, only that account gets answers, even if the username
   changes later or someone else takes it. A new username from the admin
   unlinks the old account.

The bot answers only private chats and only linked accounts, with at most 20
links an hour per account. Links work once and for one hour. They need the
link address (see [One-time profile links](#one-time-profile-links)). The
event log records everything the bot does, with the actor `telegram`.

The bot keeps **one menu message** per chat. A button under the menu changes
that message in place (*Назад* / *Главное меню* go back). A typed command
(`/start`, `/connect`, `/devices`, `/help`, or a label of the keyboard of
2.7-2.13) sends the menu again at the bottom. It also deletes the old menu and
the typed message. Telegram lets a bot delete only messages of the last 48
hours, so an older menu keeps its text and loses its buttons.

The first menu after the upgrade also removes the old keyboard. Menus are protected (no
forwarding or saving), so a link shown in a menu leaves the chat when the
person goes back.

* A person who was linked a moment ago starts with **setting up a device**.
  Everyone else gets the main menu. It shows "N из K" devices and a line per
  Apple relay device and Xray key (● online now, ○ not, with its name and when
  it was last seen). It also shows the OpenVPN devices connected now, the
  access (full or guest) and its end date.
* **+ Устройство**: the bot first asks *what the device is* (iPhone / iPad,
  Android, Mac, Windows, Linux / router). The answer picks the way to connect:
  Apple Relay on iPhone, iPad and Mac (no app), OpenVPN elsewhere.
  *Другие способы* lists the rest, Xray among them. Then come up to three
  steps:
  1. The app: a button to the App Store, Google Play or the download page
     (OpenVPN Connect, Happ).
  2. The one-time link: *Открыть ссылку*, *Скопировать ссылку* and *QR-код*
     (a photo to scan with another device, deleted after 10 minutes).
  3. A check: the bot looks at the devices online now and says whether the new
     one is there.

  The bot never shows keys in the chat. The one-time page shows them. The
  relay profile gets the name of the device picked (e.g. "iPhone"). An Xray
  device has the name that its app sends.
* When all places are taken, the bot names the device unused for the longest
  time, with a button to delete it. *Попросить ещё место* asks the admin who
  added the person (below) for one more place.
* **Мои устройства**: a button per relay device and Xray key, and one for
  OpenVPN. A device's card shows the type, when it was installed or issued,
  and when it was last seen. It has *Переименовать* (the person types the name
  as an answer), *Перевыпустить* and *Удалить*. *Перевыпустить* is for a lost
  or broken phone: the old profile or key stops at once, and a link to a new
  one for the same device follows. On a phone that is still in use, delete the
  old relay profile before you open the link. Removing a device frees its place without
  asking you. It counts toward the 20 actions an hour, and the event log
  records it (`config_removed_by_client`).
* **Помощь**: short fixes for "не подключается", "не открывается сайт" and
  "медленно", how it all works, and *Написать админу*. With that button, the
  next message goes to the admin who added the person.

### Bot admins

**Settings → Telegram → Bot admins** lists the Telegram accounts that add and
manage users in the bot, by `@username` or by numeric ID. A username gets the
ID of its account on the first message, as for a client. The main menu of
such an admin counts their users and the users online now. It has
*Мои пользователи*, *+ Пользователь* and, when there are any, *Запросы (N)*:

* **+ Пользователь**: the admin enters the person's Telegram username, and
  optionally a client name (`@ivan_petrov ivan-phone`). Without a client name,
  the username is the name. For a person who is reached by an invite link
  alone, the admin enters only a client name, without `@`. Then the admin sets
  the rights: full access or guest, 30 days, 90 days or a year, and the number
  of Apple relay and Xray configs. *Создать* makes the client in the same way
  as the web UI. It sends a one-time start link (7 days) as a separate message
  to forward. With a username, the person can also write to the bot directly.
* The list of the users that **this admin added**, two per row: ● online now,
  ○ not, ⏸ suspended, ✕ expired, then the name and the places used of the
  limit. *Фильтр* cycles through all, online, without devices and suspended.
* A card for each user shows the access, the end date, the state of the
  Telegram link, when the user was added, the places in use and a line per
  device. The card has these buttons:
  * *Устройства*: delete a device, after a confirmation. The person is told.
  * *Выдать ключ*: a one-time link as a separate message to forward, for a
    person who does not use the bot.
  * One place more or less.
  * *Продлить*: a new certificate for 30/90/365 days from today. The bot
    offers it only when it ends later than now. The person is told to fetch a
    new OpenVPN profile.
  * Guest / full access.
  * *Приостановить* / *Возобновить доступ*, as in the web UI. Suspending asks
    first. The person is told both times.
  * A new invite link.
  * *Отозвать доступ*, after a confirmation.
* **Requests**: a request for one more place arrives as a message with
  *Разрешить* / *Отказать*. A message from a user arrives with *Готово*. The
  bot writes the answer into that message, and the person hears it.
  *Запросы* lists the open ones. A request goes to the admin who added the
  user while that admin is listed and has written to the bot. Otherwise it
  goes to your chat.
* That admin also hears when one of their users links Telegram or installs a
  new device.

Your own chat (*Your chat ID*) manages every client in the same way. An access
request from an unknown account arrives there with an *Добавить* button. Bot
admins act through the same code as the web UI. The event log names them as
`telegram:@username`. When you remove an admin, the clients they added stay.
The users list has *Поиск* (part of a client name or Telegram username).

### The owner's chat

Your chat (*Your chat ID*) also gets the functions that only the owner of the
server has:

* **Main menu**: whether OpenVPN, Apple Relay and Xray work (the relay and
  Xray only when set up), what is connected now over each, the users, the
  users online and the bot admins. This part is above your own devices when
  your account is also a client. A bot admin who is a client sees their
  users' count in the same way. The bot reads typed answers (search, a new
  admin, a broadcast) in a private chat only.
* **Сервер**: the same per part, the traffic today, the version, and
  *Перезапустить OpenVPN* / *Перезапустить Xray*. These use the web UI's
  restart and 3x-ui's `restartXrayService`. A restart asks first. The
  confirmation works once and for two minutes.
* **Alerts**: when a part has not worked for a minute, the chat gets one
  message with *Сервер* and *Тихо 1 ч* (no alerts for an hour). It gets
  another message when the part works again. A part with no answer yet (right
  after a start, or when 3x-ui does not answer) counts as unknown, not as
  down. The state is kept in the database, so a restart of the UI does not
  repeat an alert.
* **Админы**: the bot admins (● has written to the bot, ○ not yet) with their
  users and limit. *+ Админ* takes `@username` or a numeric ID, as Settings
  does. An admin's card sets the **limit of users** that the admin may add (5,
  10, 20, 50 or none). Any number is possible through
  `PUT /api/telegram/admins/{id}`. The card also lists *their users* and
  removes the admin. A revoked user frees a place. An admin at the limit is
  told to ask you.
* **Рассылка**: one message to all users, to users with Xray keys, to users
  with Apple relay devices, or to the users of one admin. Only users with a
  linked Telegram and working access (not expired, revoked or suspended) get
  it. Before *Отправить*, the bot shows the text and the number of
  recipients. It sends about 20 messages a second, one broadcast at a time.
  Then it reports how many were delivered. A person who blocked the bot counts
  as not delivered.

`/add <name> @username` (full access, the usual validity) still works from
your chat and from bot admins.

## Upgrading to 5.0

5.0 removes the code that carried older releases forward. It updates only a
server on 4.1. Installed OpenVPN and Apple relay profiles keep working.

Upgrade a server on 3.x to 4.1 first. That step moves the state into `data/`.
The helper only renames inside the checkout, and you can run it again:

```shell
cd ~/openvpn-server &&
sudo docker compose --profile profile-signing down &&
git fetch --tags &&
git show v4.1.0:scripts/move-to-data.py > /tmp/move-to-data.py &&
sudo python3 /tmp/move-to-data.py --repo "$PWD" &&     # --dry-run first to see the list
git checkout v4.1.0 &&
python3 scripts/setup-env.py &&
sudo docker compose up -d --build --remove-orphans
```

Make sure that clients connect. Then run `git checkout main` and continue
below. A server older than 3.0 first follows the "Upgrading to …" sections of
the README at tag v4.1.0.

From 4.1:

```shell
cd ~/openvpn-server &&
git checkout main &&
git pull --ff-only &&
python3 scripts/setup-env.py &&            # adds RELAY_PROFILE_SIGNING_TOKEN to .env
sudo docker compose up -d --build --remove-orphans
```

Then check three things:

1. **The relay is reached directly**: the router forwards **TCP and UDP
   8443** to this server, not to a gateway. If `.env` has
   `APPLE_RELAY_HTTP2_TLS_BIND=off`, `APPLE_RELAY_HTTP2_BIND` or
   `APPLE_RELAY_TRUSTED_PROXIES`, delete them. With `off`, HTTP/2 stays off.
   The relay URL does not change.
2. **Profile signing**: the signer now runs by default. It signs with the
   certificate in `data/relay-tls/`. If **Relay → Profile signing** has a
   saved URL (for example, the signer of a gateway), choose **Use
   environment**.
3. **No gateway file**: Settings no longer exports `network.private.json`. If
   a gateway or reverse proxy from before 5.0 has routes for the relay and the
   signer, you can remove them. Keep the website route, in any reverse proxy.

A backup made before 5.0 restores on 4.1 only. Restore it with v4.1.0, then
update.

## Layout

```
docker-compose.yml   the stack; .env next to it holds its settings and secrets
services/
  openvpn/           OpenVPN image: entrypoint, CLI scripts (bin/), defaults/ for data/
  web/               web UI (Python/FastAPI), the Telegram bot and the relay-policy service
  relay/             Apple Network Relay (Go)
  signer/            profile signer (service profile-signer)
  relay-cert/        the relay's certificate (lego)
  xui/               3x-ui start script
  postgres/          database role setup (application and read-only policy logins)
scripts/             host scripts: setup-env.py, backup.sh, upgrade.sh, relay-capture.sh
tests/               end-to-end, upgrade, relay stack, browser and firewall tests
data/                the server's state, not in Git (mounted at /etc/openvpn):
  server.conf          OpenVPN server configuration
  fw-rules.sh          your additional iptables rules, applied at start
  config/client.conf   template for client profiles ("remote" line managed by the UI)
  config/easy-rsa.vars easy-rsa settings used when a *new* PKI is created
  config/management.pw generated management-interface password
  config/network/      private network settings from the UI
  config/acme/         lego's account and the relay certificate's history
  pki/                 easy-rsa PKI (CA, certificates, CRL, tls-crypt keys)
  clients/             generated .ovpn profiles, 2FA secrets and QR codes
  staticclients/       per-client "ifconfig-push" files (static IPs)
  guests/              one empty file per guest client
  suspended/           one empty file per suspended client
  xui/                 3x-ui's database and the UI's panel token
  relay-tls/           the relay's certificate (APPLE_RELAY_TLS_DIR)
  db/                  PostgreSQL dumps for a restore
  backups/             daily backup archives written by the UI
  log/                 openvpn.log, openvpn-status.log, oath.log
```

`scripts/setup-env.py` creates `data/`. It writes `server.conf` and
`config/client.conf` from `services/openvpn/defaults/`. The OpenVPN container
adds `fw-rules.sh` and `config/easy-rsa.vars` on its first start. Paths in
this README without `data/` (`server.conf`, `pki/`, `clients/`, ...) are
inside `data/`.

## Host networking

All three containers run in the network namespace of the host. Nothing is
published, so there is no port mapping to keep in sync:

| | Where it comes from |
|---|---|
| VPN ports | the `local` lines in `server.conf`, bound directly on the host |
| Web UI | host port `8080` |
| Apple relay | host UDP and TCP port `8443` (HTTP/3 and HTTP/2, its own TLS) |
| Management interface | `127.0.0.1:2080` on the host, behind a generated password |

Consequences to know:

* **IPv4 forwarding must be enabled on the host.** In this mode the kernel
  rejects network sysctls per container, so the container cannot set it. Run
  `sudo sysctl -w net.ipv4.ip_forward=1`. The Docker daemon usually enables it
  already. Without forwarding, the entrypoint does not start and says why.
* **The host firewall now applies to incoming connections.** People often
  miss this point. A published Docker port is reached through DNAT and the
  `FORWARD` chain. This is the well-known reason why `firewalld` and `ufw` do
  not affect it. A host-networked service is reached through `INPUT`, where
  those rules apply, so you must open the VPN port and the UI port
  explicitly. With firewalld:

  ```shell
  sudo firewall-cmd --permanent --add-port=1197/udp   # the "local" lines of server.conf
  sudo firewall-cmd --permanent --add-port=1196/tcp
  sudo firewall-cmd --permanent --add-port=8080/tcp   # web UI
  sudo firewall-cmd --permanent --zone=trusted --add-interface=tun0
  sudo firewall-cmd --reload
  ```

  With ufw: `sudo ufw allow 1197/udp`, `sudo ufw allow 1196/tcp` and
  `sudo ufw allow 8080/tcp`.
* **The other firewall rules are the host's rules.** MASQUERADE, the `DROP`
  rules for the guest subnet and, with `OVPN_STRICT_FORWARD=1`, the `FORWARD`
  policy `DROP` apply to the host. That policy is Docker's own default. To
  leave the policy alone, set `OVPN_STRICT_FORWARD=0`.
* `tun0` and the routes appear on the host. OpenVPN sees the real client
  addresses instead of the Docker bridge.
* Port `8080` and the VPN port must be free on the host. Anything that runs on
  the host can reach `127.0.0.1:2080`, not only these two containers. The
  management password file is `data/config/management.pw` (mode 600).

## The public address and the TCP fallback

OpenVPN listens on UDP and TCP at the same time (OpenVPN 2.7 multi-socket):

```
proto udp
local * 1197 udp     # fast, tried first
local * 1196 tcp     # for networks that block or mangle UDP
```

Every profile gets one `remote` line per socket, UDP first, and
`server-poll-timeout 10`. If a client gets no answer over UDP within 10 s, it
switches to TCP by itself, with the same certificate and the same VPN address.
Your router must forward both ports. When you add or remove a `local` line in
`server.conf`, the `remote` lines of the profiles change to match.

| | Set in | Meaning |
|---|---|---|
| `local * <port> <proto>` | `server.conf` | what OpenVPN binds on the host |
| `remote <host> <port> <proto>` | host: **OpenVPN → Settings** or `OVPN_PUBLIC_HOST`. Port per protocol: **OpenVPN → Settings** | what clients dial |

The public port is the listening port by default. Change it in Settings only
when a router forwards a different public port. The Overview flags the
difference, because it is legal but usually a mistake. The protocols cannot
differ that way, so they always follow `server.conf`. Changes to the `local`
lines take effect on a plain restart: `docker compose restart`.

Environment variables of the `openvpn` service:

| Variable | Default | Purpose |
|---|---|---|
| VPN and guest subnet | From `server.conf` (guests: its upper half) | set in OpenVPN → Settings |
| `OVPN_EGRESS_IFACE` | default-route interface | interface used for MASQUERADE |
| `OVPN_STRICT_FORWARD` | `1` | only VPN-originated traffic and replies are forwarded |
| `OVPN_MSS` | `1320` | TCP MSS clamp for tunnel traffic, `0` = off |
| `OVPN_TCP_CONGESTION` | `bbr` | TCP congestion control the host should use (relay over HTTP/2, OpenVPN over TCP). Empty = leave the host's. If the container cannot set it, the log gives the host command |
| `OVPN_MAX_DEVICES` | `10` | connections one certificate may have at the same time, `0` = no limit |
| `OVPN_LOG_STDOUT` | `1` | mirror openvpn.log to `docker logs` |
| `OVPN_LOG_MAX_BYTES` | 10 MiB | rotate openvpn.log (checked every minute) above this size |
| `OVPN_CRL_RENEW_DAYS` | `30` | regenerate the CRL when it expires within this many days |

The `.env` file (see `.env.example`) sets `OPENVPN_ADMIN_USERNAME`,
`OPENVPN_ADMIN_PASSWORD`, `OVPN_PUBLIC_HOST`, `OVPN_PROFILE_BASE_URL`,
`OVPN_BACKUP_RECIPIENT`, `OVPN_UI_SECURE_COOKIES`, `OVPN_UI_BIND` and
`OVPN_UI_TRUSTED_PROXIES`.

Environment variables of the `web` service for backups: `OVPN_BACKUP_KEEP`
(14 archives, `0` = no backups), `OVPN_BACKUP_DIR` (`/etc/openvpn/backups`)
and `OVPN_BACKUP_RECIPIENT` (see [Backup](#backup)).

## Web UI

OpenVPN and the Apple relay are two ways in for the same clients, and the
pages count them together. Traffic, sessions, "online" and "last seen" cover
both, and the split shows next to each number.

* **Periods**: today, yesterday, this week (from Monday), this month, last
  month, all, or two dates of your choice, in the browser's time zone. The
  exact start and end show under the buttons.
* **Overview**: **Needs attention** lists errors first, then warnings, each
  with one action. The errors are: management interface unreachable, profile
  host, TLS key, CRL, static IPs, 2FA secrets, the traffic collector, a
  service down. The warnings are: expiring client, CRL, server and CA
  certificates, no recent backup, many rejected attempts. The sidebar shows
  their count on every page.

  **Services** shows OpenVPN, Apple relay, relay
  policy, PostgreSQL, Xray and the Telegram bot (with the time of its last
  poll). **Connected now** lists the clients connected over either channel,
  with a disconnect button.

  Below them are the charts:
  * *Online now*: clients (not connections) with an OpenVPN connection or an
    open relay connection, and the download, upload and throughput.
  * Traffic over the period (CSV export) and the top clients, for all
    channels (OpenVPN, relay, Xray) or one.
  * Busiest hours (weekday and hour, last 7 days).
  * Throughput in the last hour.
  * Active clients per day (last 14 days).
  * Traffic by channel.
  * Download speed while in use (last 14 days, CSV export): the mean
    download speed and the fastest minute of each channel, and per client.
    Only minutes with at least 1 MB downloaded over one channel count.
  * Traffic by podkop section.
  * Rejected connection attempts of the last 24 h, OpenVPN and the relay.

  Xray traffic comes from the per-key counters of 3x-ui, read every 20
  seconds.
* **Clients**: the list shows the state (online and over what, valid,
  expiring, expired, revoked), expiry, last seen, **devices**, traffic in the
  period and session count. **Devices** shows what is connected now: OpenVPN
  connections, Apple relay devices with an open connection, and Xray keys with
  recent traffic as 3x-ui reports it. Under them are the relay devices and
  Xray keys that the client holds ("N of K").

  Filters (online, needs renewal, never connected, guests, suspended, and
  more) are links (`#/clients?filter=never`). **Save view** keeps a filter,
  sort and search in the sidebar (in this browser). Tick clients to renew,
  set guest or full access, suspend or revoke them in bulk.

  A client's page has these tabs:
  * **Overview**: its OpenVPN profile, relay devices and Xray keys, recent
    activity and the note.
  * **Traffic**.
  * **Sessions**: one list of its OpenVPN visits and relay sessions.
  * **Relay flows**: every finished relay connection of the last 7 days with
    time, destination, result, duration and bytes, with a filter by
    destination.
  * **History**.

  The side rail sends a profile. It also holds access, 2FA, static IP, config
  limit, the certificate and a folded danger zone.

  **New client** takes the name, the note, the access (full or guest) and the
  profiles to send. Under Advanced, it takes validity, static IP, key
  passphrase, 2FA and config limit. Then it delivers the profiles in one step,
  by the Telegram bot, one-time links, email or a download.

  Other actions: download the `.ovpn` profile (always regenerated from the
  current template), or share it with a one-time link and QR code. Switch
  between full access and guest. Show the 2FA QR code and the rejected
  connection attempts. Disconnect, suspend, renew, revoke, delete.

  **Suspend** closes every way in and removes nothing. OpenVPN sessions end at
  once. Open relay connections end within seconds (the relay checks them every
  5 s). Xray keys stop as soon as 3x-ui switches them off. One-time links stop
  working. **Resume** brings all of it back without new profiles or keys.
* **Sessions**: OpenVPN and relay sessions in one list (filter by either). For
  OpenVPN, it shows every connection with duration, source address, protocol
  (UDP or the TCP fallback), device (platform and client version), VPN IP,
  bytes and how it ended:
  * *left*: the client said goodbye.
  * *timed out*: the client vanished.
  * *closed*: a TCP connection ended.

  Reconnects of one client from one address at most 15 minutes apart show as
  one *visit*. To see every connection, turn off **Merge reconnects**.
  **Connection quality** sums it up per client for the selected range:
  sessions, median length, share under a minute, endings and share over TCP.
  See [Phones](#phones-many-short-sessions).
* **OpenVPN** (the Server page before 5.3): OpenVPN version, management
  status, PKI expiry dates and CRL regeneration. The page also has the switch
  to enforce 2FA, the control channel key (shared or per client), and the
  settings: the address and ports in profiles and the VPN network. It has editors for `server.conf`,
  `client.conf` and easy-rsa vars (a `.bak` is kept) and the restart button.
  It also has the logs (openvpn.log, 2FA log, status file, see *Logs*), the backup
  status with a **Back up now** button, and the audit log. The audit log shows what admins did. VPN connections are sessions, not
  audit events.
* **Relay**: the relay's state, settings, profile signing, activity and log.
* **3x-ui**: Xray on or off for clients, the protocols 3x-ui has, its log and the link to the panel.

### Logs

The OpenVPN, Relay and 3x-ui pages show the log of their service. The web
service reads new lines every few seconds and stores them in the database
for 14 days: openvpn.log and the 2FA log, the relay's log and the 3x-ui panel
log. Pick **From** and **to** to see the lines of a time range, search them,
or **Download** them as a text file (20000 lines at most). Without a range,
the card shows the newest 1000 lines. The times are in the browser's time
zone.

* OpenVPN lines keep the time they start with. The relay's lines have the
  time the relay wrote them. 3x-ui lines have the time this service read
  them, because 3x-ui can use another time zone.
* The management lines of the UI's own polling (`status 3`, `load-stats`,
  `version`, client connected and disconnected) are not stored.
* Backups do not include the stored lines.
* The history starts with version 5.6.0. Lines from before the upgrade are
  not stored.
* The OpenVPN status file is a snapshot, not a log. Its tab shows the file
  as it is now.
* **Settings**: the domain and website hostname, the reverse proxy,
  Telegram, email, the router, the admin password and the theme.

The UI reads traffic every 5 s from the status file that OpenVPN writes
(`status ... 5`, `status-version 3`). A management `status` command would be
logged on every poll. If there is no status file, the UI falls back to the
management interface.

The UI reads relay traffic every 5 s from the relay's
status. It stores both per client and source: per minute for two days, per
hour for 90 days and per day forever. The relay's connection log names the
destinations that a client opened (host and port, never content). The log is
deleted after 7 days. Tell your users about it. The UI counts bytes from the
client's point of view: *download* is what the server sent to the client.

To restart OpenVPN, the UI sends `SIGTERM` through the management interface.
The container entrypoint supervises the process. It rebuilds the firewall
rules from the current `server.conf` and then starts OpenVPN again with that
file. This way, a changed DNS server or pushed route reaches the guest rules.
A revoked certificate needs no restart: OpenVPN reads the CRL again on every
connection, and the UI kills the active session.

Both containers repair themselves, because Docker only marks a container
unhealthy and leaves it running. The UI asks its own `/healthz` every 30 s and
exits after four failures in a row. Then `restart: unless-stopped` starts a
new one. `/healthz` also fails when the thread that records sessions and
traffic has stopped. The entrypoint restarts an OpenVPN process that stays
alive but no longer writes its status file.

History belongs to a certificate, not to a name. A new client under the name
of an earlier one starts a new history, and the old sessions stay listed as
"name (earlier)". A renewal keeps the history (same key). The UI reads the
connection attempts that OpenVPN rejects from `log/openvpn.log` and
`log/oath.log`. The reasons are a revoked or expired certificate, an unknown
control channel key, a wrong 2FA code, or too many devices on one
certificate. The UI counts the attempts per day, client, reason and source
address.

The device, protocol and ending of a session also come from `log/openvpn.log`
(`peer info: IV_PLAT`, `IV_GUI_VER`, and the `SIGTERM[...]` / `SIGUSR1[...]`
line that ends a client instance). If a connection is shorter than the 5 s
between two status files, the UI records it from the log alone, without
traffic.

### Phones: many short sessions

OpenVPN Connect on iOS and Android drops the tunnel each time the phone sleeps
and connects again when it wakes. It also does this for the short wake-ups
that a locked phone makes on its own. A phone thus shows hundreds of sessions
a day. Most of them are under a minute and end with *left*. This is how the
app behaves, not a fault of the server. Two settings in the app change it
(OpenVPN Connect > Settings):

| Setting | Effect |
|---|---|
| **Battery Saver** on | the app does not reconnect while the phone is locked: far fewer sessions, but a locked phone's traffic goes around the VPN |
| **Seamless Tunnel** on | the internet is blocked while the VPN is paused or reconnecting: nothing goes around the VPN, but with Battery Saver on a locked phone is offline |

*Timed out* sessions and sessions over TCP need a look. A timed-out session
means that the client lost the network without saying so. A session over TCP
means that UDP did not get through on the client's network within 10 s.

### One-time profile links

**Share link** on a client page makes a link that gives out one profile once
and then expires (1 h to 7 days). The profile is the OpenVPN profile or, when
Apple relay profiles are offered, the relay profile.

The link (`https://.../p/<token>`) opens a small page. For OpenVPN, the page has
*Open in OpenVPN Connect* and *Download*. For the relay, it has *Install the
profile* (open it in Safari on the device). A view of the page does not use
up the link, so you can send it through a messenger that fetches links for a
preview. The profile is at `/p/<token>/download`, once. For OpenVPN, the QR
code holds the form `openvpn://import-profile/https://.../p/<token>/download`.
A phone that scans it opens OpenVPN Connect and imports the profile.

A link is spent only when the profile was really delivered. A spent link gives
out the same file for 10 more minutes, without a new relay device.
This is because iOS fetches a relay profile twice: first Safari, then the
profile installer. After that, the link is dead.

Links use the link address `OVPN_PROFILE_BASE_URL`. If it is empty, they use
`https://<website hostname>` from Settings → Network. The reverse proxy serves
that hostname from anywhere. Outside the trusted networks, only `/p/`,
`/s/` and `/acme/` answer there (see [How the pieces fit](#how-the-pieces-fit)). Set
Settings → Reverse proxy → Proxy addresses to the address of the proxy. Then
failed attempts are rate limited per visitor, not per proxy.

## CLI

These scripts are in `services/openvpn/bin/`. Both containers have them as
`/opt/app/bin/*`:

```shell
docker exec openvpn /opt/app/bin/genclient.sh <name> [static_ip]   # OVPN_CERT_DAYS, OVPN_KEY_PASSPHRASE via env
docker exec openvpn /opt/app/bin/mkovpn.sh <name>                  # (re)build clients/<name>.ovpn
docker exec openvpn /opt/app/bin/renew.sh <name>                   # new cert, same key; old one stays valid
docker exec openvpn /opt/app/bin/revoke.sh [--renewed] <name> [reason]
docker exec openvpn /opt/app/bin/rmcert.sh <name>                  # remove profile/2FA/static IP of a revoked client
docker exec openvpn /opt/app/bin/oath-sec-gen.sh <name> [issuer]   # enrol 2FA, prints otpauth:// URI
docker exec openvpn /opt/app/bin/oath-sec-rm.sh <name>
```

`rmcert.sh` never edits `pki/index.txt`, on purpose. The CRL is made from that
file. If a revoked entry were dropped, that certificate would be valid again.

## Subnets, guests, devices and the firewall

`server 10.8.0.0 255.255.255.0 nopool` is one tunnel subnet. With
`topology subnet`, OpenVPN only accepts addresses inside it:

| Addresses | For |
|---|---|
| `10.8.0.2-99` | dynamic pool (full access) |
| `10.8.0.100-127` | static IPs (full access) |
| `10.8.0.128/25` (`GUEST_SUB`) | guests: internet and the pushed DNS servers, no LAN |

One certificate can be used on several devices at once (`duplicate-cn`).
`services/openvpn/bin/client-access.sh` (`client-connect`) gives every device
its own address. Each device of a guest gets a free address from the guest
range. A static IP goes to the first device that connects, and the other
devices get a dynamic address. Choose **Guest** in the New client dialog or on
the client page. The change applies the next time a device connects.

One certificate gets at most `OVPN_MAX_DEVICES` (10) connections at a time, so
a copied profile cannot fill the server. A device over the limit is refused
and listed under *Rejected connection attempts*. Its OpenVPN client takes the
refusal as final and stops trying, so someone must connect it again by hand.
If one certificate really serves that many devices, raise the limit. A device
that changes network (Wi-Fi to mobile) keeps its old connection for up to two
minutes. For that time it counts twice and gets a second address.

For guests, the entrypoint allows the pushed DNS servers (see
[Guests](#guests-internet-no-lan)) and drops everything local. This includes
traffic to other VPN clients and to the server host itself. The rest goes to
the internet.

The rules are in the chains `OVPN-NAT`, `OVPN-INPUT`, `OVPN-FORWARD` and
`OVPN-ACCEPT`. `OVPN-FORWARD` hooks into `DOCKER-USER` when Docker manages the
firewall, or else into the top of `FORWARD`. `OVPN-ACCEPT` is at the end of
`FORWARD`.

The chains are flushed and rebuilt every time OpenVPN starts, also
on a restart from the UI. They are also checked once a minute. If a firewall
reload on the host removed them, they are installed again. `fw-rules.sh` runs
in between. Append your own rules to `OVPN-FORWARD` there.

`OVPN-MSS` (table `mangle`) lowers the TCP segment size of connections through
the tunnel to `OVPN_MSS` (1320). Then an encrypted packet fits networks with an
MTU down to 1412. Mobile networks often carry less than 1500.

OpenVPN's own
`mssfix` does this only without kernel offload. With DCO on Linux, the data
packets never pass through OpenVPN. OpenVPN Connect and the Windows client also
clamp on their side. The rule covers the clients that do not. `OVPN_MSS=0`
turns it off.

Clients get the DNS server both as `dns server` (OpenVPN 2.6+, Connect 3) and
as `dhcp-option DNS` (older clients). IPv6 is also routed into the tunnel and
answered there with "no route" (`block-ipv6`), so it cannot bypass the tunnel.
A private `fd00:8::/64` exists only for that. With kernel offload, OpenVPN
never sees those packets, so `ip6tables` chains with the same names drop
everything that arrives from that network. Without them, a client that
ignores the pushed `block-ipv6` could reach the server host over IPv6, guests
included.

## Control channel key

By default, every profile carries the same `tls-crypt` key. The OpenVPN page
can switch to `tls-crypt-v2`: one key per client, generated into `pki/tc2/`.
With it, a leaked profile no longer exposes a key that all clients share. The
server also drops packets from unknown clients before any TLS work.

Right after the switch, give out the profiles again (Share link). The switch
changes every profile, and after a restart of OpenVPN only the new profiles
connect. The same button switches back.

## Two-factor authentication

1. Enable 2FA per client (Clients → client → *Enable 2FA*) and let the user
   scan the QR code. The profile gets `auth-user-pass`.
2. Enforce 2FA on the OpenVPN page and restart OpenVPN. This adds
   `auth-user-pass-verify /opt/app/bin/oath.sh via-file` and
   `auth-gen-token 43200` to `server.conf`.

`oath.sh` applies these rules:

* The username must be equal to the common name of the certificate.
* It rejects clients without an enrolled secret.
* It accepts one time-step of clock drift.
* It refuses a code that was already used.
* After five wrong codes in a row, a client must wait five minutes.

Attempts are logged to `log/oath.log`. The secrets are in
`clients/oath.secrets` (`name:hex`). Only the unprivileged user that OpenVPN
runs as can read them.

## Configuration notes (OpenVPN 2.7)

`server.conf` is the file you mount, and the UI can edit it. These differences
from older setups are useful to know:

* `dh none`: OpenVPN uses ECDH, and no DH parameters are generated.
* `tls-crypt pki/ta.key`: profiles embed `<tls-crypt>`. Profiles made for a
  `tls-auth` server must be regenerated (download them again).
* `persist-key` is gone, because it is always on in 2.7.
  `explicit-exit-notify` affects only the UDP socket.
* `push "block-outside-dns"` protects Windows clients from DNS leaks. Other
  platforms log a harmless "Unrecognized option" line and continue.
* `management 127.0.0.1 2080 /etc/openvpn/config/management.pw`: keep the
  address and port, because the UI depends on them. With host networking, this
  is the loopback of the host.
* The `local` sockets are bound directly on the host. A profile's `remote`
  line may name a different port when one is forwarded to the other. It never
  names a different protocol. See
  [The public address](#the-public-address-and-the-tcp-fallback).
* Data-channel offload (DCO) is compiled in. OpenVPN uses it automatically
  when the host kernel has the `ovpn` module (Linux 6.16+). DCO makes OpenVPN
  fast (several Gbit/s instead of several hundred Mbit/s), and it is the newer
  code. OpenVPN 2.7.7 has an open bug: the whole server exits when the kernel
  drops a client at the wrong moment
  ([OpenVPN issue 1111](https://github.com/OpenVPN/openvpn/issues/1111)). The
  entrypoint restarts it within 5 s, and clients reconnect. If
  `docker logs openvpn | grep "exited with code"` shows such exits and a home
  line does not need the speed, add `disable-dco` to `server.conf` and
  restart. The tests in this repository run without DCO.

New PKIs use EC secp384r1 keys (`config/easy-rsa.vars`). An existing RSA PKI
keeps working. easy-rsa reads `pki/vars` inside the PKI.

## Backup

Once a day, the UI writes an archive to
`data/backups/openvpn-backup-<time>.tar.gz` and keeps the newest 14. An
archive holds `server.conf`, `config/`, the PKI, the profiles and 2FA secrets,
static IPs, guests, `fw-rules.sh`, `docker-compose.yml`, `.env` and a
consistent PostgreSQL custom-format dump (`db/openvpn-ui.pgdump`). The Server
page shows the last archive and has **Back up now**. The Overview warns when
the last backup is older than three days.

An archive contains the CA key, so only root can read it. It is on the same
disk as the server. Keep a copy on another machine. You can mount one there
(`- /mnt/nas/openvpn-backups:/etc/openvpn/backups` in `docker-compose.yml`),
or copy the directory with `rsync` from cron.

Encrypt the archives before they leave the server. A person who reads a copy
can issue certificates for your VPN. Make a key pair with
[age](https://github.com/FiloSottile/age) on your own computer. Put the public
key into `.env` and keep the private key file off the server:

```shell
age-keygen -o backup-key.txt          # prints "Public key: age1..."
echo 'OVPN_BACKUP_RECIPIENT=age1...' >> .env && docker compose up -d
```

The archives are then written as `.tar.gz.age`, and the OpenVPN page says
*encrypted*. If the key in `.env` is not valid, backups fail with an error.
They are not written unencrypted.

```shell
sudo scripts/backup.sh -b ~/openvpn-server ~/backup/openvpn-$(date +%F)     # a copy by hand (-y: no question)
docker compose down
sudo scripts/backup.sh -r ~/openvpn-server ~/backup/openvpn-2026-09-05      # restore that copy
sudo scripts/backup.sh -r ~/openvpn-server data/backups/openvpn-backup-20261002-080139.tar.gz   # or an archive
sudo scripts/backup.sh -i backup-key.txt -r ~/openvpn-server data/backups/openvpn-backup-20261002-080139.tar.gz.age   # an encrypted one (needs age)
scripts/upgrade.sh --sudo-docker
```

Restore database data into an **empty** PostgreSQL application database. The
helper refuses to overwrite an existing one. Keep the old host/volume intact
until you verify the recovery. For disaster recovery on a new host,
clone the current repository, restore the archive, then run the helper. The
helper imports the PostgreSQL dump.

## Security notes

* **The admin login** limits attempts per user name and per address. After
  five wrong passwords for one name, or twenty from one address, each further
  attempt must wait. The wait starts at 2 s and doubles up to 5 min. The UI
  has no HTTPS of its own. Keep it on the LAN or behind a reverse proxy.
* **The configuration editors** refuse to add or change a line that makes
  OpenVPN run a program, load a plugin or write to another file (`up`,
  `plugin`, `client-connect`, `script-security`, `log-append`, `status` and
  the like). This applies to `server.conf` and to the client template. In the
  easy-rsa variables, the editors refuse everything but `set_var` lines for
  the certificate fields, the key type and the lifetimes. Lines already in the
  file stay. This keeps a stolen admin session from becoming root on the
  server or on the clients. Make such changes in the files on the server.
* **What the UI container can still do**: it runs as root, with only the
  capabilities to manage file ownership and permissions, and with a read-only
  root filesystem. But it mounts `data/` read-write, because it owns the PKI,
  the profiles, the configuration and the database. `fw-rules.sh` is in the
  same directory, and the OpenVPN container runs it as root. The UI offers no
  way to write that file, but a code-execution bug in the UI would reach it.
* **Audit log**: entries older than a year are removed. Sessions and daily
  traffic are kept.
* **Dependencies**: the OpenVPN and easy-rsa tarballs are pinned by SHA-256.
  The Python packages are pinned by version and file hash
  (`services/web/requirements.txt`). The base images are pinned by tag, and
  `apk upgrade` runs at build time, so two builds of one release can differ
  in Alpine packages.

## Development

```shell
python3 tests/run-ui.py                  # UI/migration tests with isolated PostgreSQL in Docker
docker compose build                     # rebuild application images
tests/e2e/run.sh                         # end-to-end test (needs Docker)
tests/e2e/upgrade.sh                     # a 4.1.0 server upgraded to this checkout (needs Docker)
```

The end-to-end test builds the images and runs the whole service with real
OpenVPN clients inside one Docker-in-Docker container, so its networks, tun
devices and firewall rules never touch the machine it runs on. It covers UDP
and the TCP fallback, the guest rules, two devices on one certificate, the
device limit, revocation, the MSS clamp, and backups (plain and encrypted)
with a restore. It runs without kernel offload. `E2E_KEEP=1` keeps the
container for a look at the UI.

More checks:

```shell
cd services/relay && GODEBUG=http2xconnect=1 go test -tags http2legacy -race ./...   # relay
python tests/relay-stack.py           # UI + policy + relay + signer containers, device certificates
python tests/browser-settings.py      # Settings pages in Chrome with a mocked API (Playwright)
bash tests/guest-portal-network.sh    # the guest firewall rules in throwaway network namespaces
tests/relay-speed/run.sh              # relay throughput and first-byte time, HTTP/2 vs HTTP/3, at 0 / 0.1 / 1 % loss (manual)
tests/parity/run.sh                   # the relay reaches what OpenVPN reaches, per role (needs Docker)
```

`relay-stack.py` creates Docker networks. On a machine whose own networks must
stay untouched, run it inside Docker-in-Docker. It also needs the test client
image: `docker build -t openvpn-relay-client:relay-test tests/relay-client`.
`relay-speed/run.sh` starts its own Docker-in-Docker container and shapes the
links only there. `RELAY_VARIANTS="old:<checkout> new:<checkout>"` compares
two relay builds, run by run.

`tests/parity/run.sh` sends one list of destinations through a real OpenVPN
client, the relay over HTTP/2 and the relay over HTTP/3. It does this as a
full-access client and as a guest, inside its own Docker-in-Docker container.
The list is in `tests/parity/cases.json`: names and addresses, TCP ports, UDP,
IPv6, the FakeIP range, the LAN, the server itself, an idle flow, 20 MB each
way and 150 flows at once. The script prints the table. It fails in these
cases:

* The relay and OpenVPN differ for a role. `tests/parity/report.py` lists the
  intended differences, with reasons.
* The relay takes more than a second to refuse.
* A guest reaches anything local.

`PARITY_KEEP=1` keeps the container, so the next run skips the image builds.

GitHub Actions runs both on every push (`.github/workflows/ci.yml`). A weekly
job (`upstream.yml`) compares the OpenVPN, easy-rsa and Alpine versions pinned
in the Dockerfiles with the newest releases. It opens an issue when one is
behind.
