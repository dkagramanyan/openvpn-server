# Access server

An access server in Docker: OpenVPN, Apple Network Relay and Xray (3x-ui),
with an administrators' web UI, live status, traffic statistics and a
Telegram bot through which clients get and manage their own access. Clients
have no website: the bot, or one-time links an administrator sends by email.

* **OpenVPN 2.7.9** and **easy-rsa 3.2.7**, built from the signed upstream
  release tarballs on Alpine 3.24.
* **Apple Network Relay** (`services/relay/`): the relay built into iOS/iPadOS 17+ and
  macOS 14+, as a per-client `.mobileconfig` profile next to the `.ovpn` one.
  Same clients, same roles, same revocation.
* **Web UI** (`services/web/`): an overview of what needs attention and the
  services, traffic statistics, per-client traffic history, sessions with device, protocol and ending, certificate lifecycle,
  static IPs, TOTP two-factor authentication, relay activity, config editors,
  log viewer, audit log, daily (optionally encrypted) backups. No JavaScript
  dependencies, light and dark theme.
* **Telegram bot** and **email**: clients fetch their profiles from the bot;
  an administrator can send one-time links to any email address. The first use
  of every key is reported in the bot and the event log.
* **Guests** get the internet (through your network and its filtering), but no LAN.
* **Security**: unprivileged containers (`NET_ADMIN` only for OpenVPN), the
  management interface on `127.0.0.1` behind a generated password, `tls-crypt`,
  TLS 1.2+ with a pinned cipher list, EC certificates, CRL auto-renewal, strict
  forwarding rules, no Docker socket anywhere. See [Security notes](#security-notes).

State lives in PostgreSQL 18 (accounts, settings, sessions, traffic, audit log),
the PKI, profiles and configuration in `data/` (see [Layout](#layout)). Originally based on
[d3vilh/openvpn-server](https://github.com/d3vilh/openvpn-server).

## Quick start

```shell
git clone https://github.com/dkagramanyan/openvpn-server
cd openvpn-server
cp .env.example .env        # set the admin password and your public host name
python3 scripts/setup-env.py   # data/, its configuration and the PostgreSQL passwords
docker compose up -d --build
```

The first start creates the CA, the server certificate, the tls-crypt key and
the CRL under `data/pki/`. Then:

| | Address |
|---|---|
| Web UI, on the server | **http://localhost:8080** |
| Web UI, from another machine | `http://<server-ip>:8080` |
| VPN endpoint | `<server-ip>:1197/udp`, falling back to `1196/tcp` (the `local` lines of `data/server.conf`) |

Sign in as `admin` with the password from `.env` (empty: a random one is
printed once in `docker compose logs web`). Open **Settings → Network**,
check the public addresses, then create clients under **Clients**.

All containers use host networking, so the host firewall applies to these
ports - see [Host networking](#host-networking). Put the UI behind an HTTPS
reverse proxy for anything but a LAN, with `OVPN_UI_SECURE_COOKIES=true`.

## How the pieces fit

```
                 ┌──────────── reverse proxy (Zoraxy, Traefik, nginx …) ─────────────┐
 browser ─ 443 ► │ access.<domain> → UI :8080 (anyone; the UI decides what answers)  │
                 └───────────────────────────────────────────────────────────────────┘
 iPhone ── 8443 tcp/udp ──────────► this server: apple-relay (own certificate)
 VPN client ── 1197/udp, 1196/tcp ► this server: openvpn · web :8080
                                    relay-policy :8447 · postgres :5433 · profile-signer :8085 (loopback)
```

* **openvpn** - the VPN and its firewall (`services/openvpn/`).
* **web** - administrators' web UI, API, one-time links and the
  Telegram bot (FastAPI, `services/web/`).
* **apple-relay** - CONNECT / CONNECT-UDP relay over HTTP/3 and HTTP/2 (Go, `services/relay/`).
* **relay-policy** - answers the relay's "may this credential go there?" from
  a read-only database login, so relay access keeps working while the UI restarts.
* **relay-cert** - issues and renews the relay's certificate (lego, DNS challenge).
* **profile-signer** - signs relay profiles with that certificate (optional,
  compose profile `profile-signing`).
* **postgres** - the UI's database, on `127.0.0.1:5433` only.

Any reverse proxy with TLS works in front of the UI. One hostname open to the
internet is enough (`access.<domain>`: the website hostname, and
`OVPN_PROFILE_BASE_URL` in `.env`); the UI decides what answers a request that
came through the proxy:

* from anywhere: the one-time links (`/p/`) and device enrolment (`/acme/`);
* from the **trusted networks** only (Settings → Network, e.g. your LAN and the
  VPN subnet): the administrators' UI, its API and the
  [3x-ui panel](#xray-3x-ui) at its path. Elsewhere they are 404, sign-in
  included, even for a browser holding an administrator cookie.

The UI takes the client's address from the proxy's `X-Forwarded-For`, so put
the proxy's own source address (only that one) in **Settings → Network →
Gateway addresses**. A request with forwarding headers from any other address
gets only the links, so set both lists first on the LAN at
`http://<this server>:8080`. Requests straight to port 8080 (LAN, VPN) are not
restricted: never forward that port on the router.

A separate link hostname also works: have the proxy add the header
`X-OpenVPN-Portal-Only: 1` there, and it answers only `/p/` and `/acme/` for
everyone. The
[Traefik repository](https://github.com/dkagramanyan/traefik) still imports the
gateway file (see [Network settings](#network-settings-and-the-gateway-file)),
but Traefik is no longer required.

## Guests: internet, no LAN

A client is either **full access** (internet, LAN, this server) or **guest**.
A guest, over OpenVPN or the Apple relay, gets the internet through this
server, so whatever your LAN router does to this server's traffic (podkop or
other filtering, its DNS) applies to guests too. Of your own network a guest
reaches nothing: no LAN, no website of yours, no administrator page.

| | OpenVPN | Apple relay |
|---|---|---|
| Full access | everything: internet, LAN, this server | everything: internet and LAN |
| Guest | internet and the pushed DNS servers | internet |

How it is enforced (`services/openvpn/bin/guest-portal.sh`):

* **OpenVPN guests** (`10.8.0.128/25`): the firewall allows the pushed DNS
  servers and drops everything local: private ranges (`10/8`, `172.16/12`,
  `192.168/16`, `100.64/10`, link-local), the networks of this host's
  interfaces, the routes pushed in `server.conf`, other VPN clients, ping, and
  this host itself. The rest goes out to the internet.
* **Relay guests**: any destination is resolved with this host's DNS and
  allowed unless it is local: private ranges, `100.64/10`, the relay host's own
  networks and the routes in Settings → Network.
* **Your public address**: a device that opens your public hostname from
  inside reaches the reverse proxy through your router (hairpin NAT), from the
  router's address. Keep that address out of the trusted networks, or guests
  count as trusted; point the hostname at this server in the router's local
  DNS, so LAN and VPN devices arrive from their own addresses.

Access is one rule per client, set in this UI, and it holds for OpenVPN and
the relay alike: a guest reaches the same things either way, a revoked or
expired certificate closes both. Changing a client between guest and full
access applies at once: connected OpenVPN devices are reconnected (they get
an address from the other range) and the relay follows within seconds;
neither profile has to be issued again. Two rules exist for OpenVPN only,
because the relay has no place for them: the 2FA code and custom rules in
`fw-rules.sh`.

## Network settings and the gateway file

**Settings → Network** is one form:

* **Public addresses** - domain, website hostname (`access.<domain>`), the
  address and ports in VPN profiles, the Apple relay URL and whether relay
  profiles are offered. Empty fields use the value shown in grey.
* **Gateway** - this server's web and relay addresses as the gateway reaches
  them, and the gateway's own source addresses (trusted for `X-Forwarded-For`).
  **Detect addresses** suggests them from this server's interfaces, the proxy
  connection and DNS; it only fills empty fields.
* **VPN network** - VPN subnet, guest subnet, client pool, DNS servers, pushed routes.
* **Trusted networks and additional websites** - the networks that reach the
  admin pages and the 3x-ui panel through the reverse proxy (a Traefik gateway
  gets the same list), and the gateway's additional websites.

**Save** writes `data/config/network/settings.conf` (mode 0600, not in Git) and the
network lines of `server.conf`; **Save and restart VPN** applies them.
**Save and download gateway file** saves and downloads `network.private.json`
for the gateway:

```sh
# on the gateway, in the Traefik folder
./manage setup --network-file ./network.private.json
sudo docker compose up -d
```

The file holds addresses and hostnames, no credentials; keep it private anyway.
With another reverse proxy, ignore the file and set the proxy's routes by hand
(see [How the pieces fit](#how-the-pieces-fit)).

A checkout from before 1.8 tracked its live `server.conf` and
`data/config/client.conf`. Copy them to `data/config/network/` (mode 0600) **before**
pulling: the entrypoint restores them from there when the runtime files are
missing, and only a new install starts from the `.example` templates.

## Apple Network Relay

Every client has an **Apple relay** download next to its OpenVPN one (client
list, client page, one-time links, the Telegram bot). The `.mobileconfig` holds the
`com.apple.relay.managed` payload (iOS/iPadOS 17+, macOS 14+) with the relay
URL and a personal bearer credential. Install it in Settings →
General → VPN & Device Management (iOS) or System Settings → Device
Management (macOS); see [Apple's guide](https://support.apple.com/102400).
Apple marks the payload deprecated from OS 27 on in favour of declarative device management.

Setup:

1. The relay's certificate and ports: see
   [HTTP/3 and HTTP/2 straight to this server](#http3-and-http2-straight-to-this-server).
2. In **Settings → Network**, set the relay URL (e.g. `https://relay.example.com:8443`),
   tick **Offer Apple relay profiles** and save.
3. **Profile signing**, with the relay's certificate: in `.env` set
   `RELAY_PROFILE_SIGNING_TOKEN` (`openssl rand -hex 32`) and
   `OVPN_PROFILE_BASE_URL`, then
   `sudo docker compose --profile profile-signing up -d --build profile-signer`.
   In **Relay → Profile signing**, set the signer URL
   `http://127.0.0.1:8085/internal/relay-sign` and the same token. Downloads
   are signed by default (`OVPN_RELAY_REQUIRE_SIGNED=true`); without a working
   signer they fail instead of falling back to unsigned files. A signer URL
   with `http://` is accepted on loopback only.

How it behaves:

* **Credentials** - one per client, reused by every download (unless profiles
  are bound to one device, see below). **Revoke relay
  access** on the client page invalidates installed profiles without touching
  OpenVPN; certificate revocation, expiry and deletion end relay access too.
  A renewal through the UI keeps the credential.
* **Destinations** - full access: everything except loopback, link-local,
  multicast and unspecified addresses. The relay resolves names itself and
  connects to the checked addresses only (no DNS rebinding). Guests: see above.
* **Live checks** - open flows are re-authorized every 5 seconds, so a role
  change, revocation or relay switch-off takes effect within about 9 seconds.
  Authorization results are cached for at most 1 second; when the policy
  service is unreachable, new requests get a retryable 503 and nothing fails open.
* **Limits** - 2048 flows in total, 512 per client (a profile sends every
  connection of the device through the relay, and a client's devices share the
  limit), 128 HTTP/2 connections with 512 streams each (`APPLE_RELAY_*` in
  `.env.example`; a value set in your `.env` wins over a new default). HTTP/2
  pings an idle connection after 10 s and drops it 5 s later without an answer.
* **Names** are resolved by the relay with this server's DNS; one answer is
  shared by the connections that ask for it at once and reused for 20 seconds.
* **IPv6 addresses**: a guest has no IPv6, and this server may have no IPv6
  route. A TCP connection to an IPv6 address the relay cannot use (apps that
  resolve names themselves open these) is carried to the server name in its TLS
  hello instead, by the rules of a connection to that name; the Relay page shows
  it with `sni=<name>`. Without such a name it is closed. UDP to such an address
  is refused at once ("no route").
* **DNS** to port 53 at any address (8.8.8.8, an IPv6 server, a name), UDP or
  TCP, is answered by this server's resolver (the first `nameserver` in
  `/etc/resolv.conf`), for guests too: an app that asks a public DNS server
  gets the LAN router's answers, as on the VPN. Shown as `dns=local`.
* **The phone's own DNS** (`APPLE_RELAY_DNS=1` in `.env`, off by default): iOS
  resolves a name with the network's DNS before it relays the connection, so on
  mobile data a carrier that refuses a name stops the connection before the
  relay sees it. With this setting every new relay profile also carries DNS
  settings (`com.apple.dnsSettings.managed`): the phone asks the relay over
  HTTPS (`<relay URL>/dns-query/<credential>`, RFC 8484) and gets this server's
  resolver's answers, as over OpenVPN; no public DNS server is involved. The
  credential is the profile's own and is checked as for a connection (a
  device-bound profile needs its certificate, so not through the gateway's
  port 8444); the queries are not in the Relay page's list, `/metrics` counts
  them (`relay_doh_queries_total`, `..._failures_total`, `..._denied_total`).
  The profile sets `AllowFailover` (the network's DNS when the relay's does
  not work), a key Apple lists for iOS 26 and later; an earlier iOS has no
  such fallback, so there names do not resolve while the relay is unreachable
  or refuses the profile. Not tested on a phone yet. Profiles installed before keep working unchanged; download
  a new one to get the DNS settings. A profile signer on a Traefik gateway must
  be the one from 2.13.6 or later: an older one refuses these profiles.
* **IPv4 addresses on 443**: apps that resolve names themselves (on a relay
  phone, with the carrier's DNS) connect to a server's real address, where a
  VPN phone gets the router's FakeIP and the router's route for the name. A TCP
  connection to such an address is answered at once; when its TLS server name
  resolves here into the router's range (`APPLE_RELAY_UDP_REFUSED`), it goes by
  that name (`sni=<name>`), otherwise to the address as asked (a server that
  speaks first waits 300 ms). QUIC to such an address is held until the server
  name in its first packets is read; a name in the router's range is refused as
  UDP to that range is (`udp_unavailable`, `sni=<name>`), and the app goes to
  TCP. With `APPLE_RELAY_UDP_REFUSED=off` none of this applies.
* **The relay is a proxy, not an IP VPN**: TCP and UDP to named destinations,
  no ping, no Bonjour, no VPN address.

Relay sessions (connections from one profile, merged until five minutes pass
without one), relay traffic and the relay's connection log are on the
**Clients** and **Sessions** pages, next to the OpenVPN ones (see *Web UI*).
The **Relay** page shows the service: state, open listeners, limits, live
connections with the reason of every refusal or failure, and profile signing.
The relay's own status endpoint (`127.0.0.1:8446`: `/readyz`, `/metrics`,
`/status`) stays on loopback; never publish it.

If a profile installs but nothing connects:

```shell
docker compose ps apple-relay relay-policy
docker compose logs --tail=50 apple-relay relay-policy
docker compose exec -T apple-relay wget -qO- http://127.0.0.1:8446/readyz
```

**When something loads badly through the relay**, `scripts/relay-capture.sh [10m]`
writes one file (`relay-capture-<UTC time>.txt`: versions, the relay's counters,
its log for that long, the host's network facts; no secrets, but client names,
destinations and client addresses) to read or send. With `APPLE_RELAY_DEBUG=1`
in `.env` (then `docker compose up -d apple-relay`) the log is complete: no cap
on lines per second, and a progress line for every open HTTP/3 connection every
10 s. The log has two kinds of JSON lines:

* `relay {...}`, one per finished flow. Beyond target, reason and byte counts:
  `conn` (the client connection that carried it) and `remote` (the client's
  address; behind the gateway, the gateway's); `dns_ms`, `connect_ms`,
  `hello_ms` (the wait for the client's TLS hello, for flows to an address);
  `first_byte_ms` (the destination's first byte; absent: it never answered),
  `up_last_ms` / `down_last_ms` (the last byte passed on each way);
  `bytes_down` is what the destination sent and `down_sent` what the client's
  stream took of it, `down_wait_ms` / `up_wait_ms` the time spent writing
  towards the client / the destination; `closed_by` (`client`, `target`,
  `relay`) and `close` (`eof`, `reset`, `cancel`, `timeout`, `idle`, `policy`,
  `shutdown`, `error`) say who ended the flow first and how; `tls` is the
  client's ClientHello as it passed (`sni`, `alpn`, `early_data`, `psk`, `ech`,
  `len`) and `tls_server` the destination's first bytes after it (`handshake`,
  `alert:<description>`, `other`, `none`); UDP flows count `dgrams_up` /
  `dgrams_down`, the largest each way and `dgram_drops` (larger than the
  client's path takes).
* `relay conn {...}`, per client connection (HTTP/3: a QUIC connection;
  HTTP/2: a TCP connection): `open` (ALPN, TLS resumption, handshake time),
  `close` (reason: `peer_closed`, `peer_error`, `peer_reset`, `idle_timeout`,
  `ping_timeout`, `handshake_timeout`, `stateless_reset`, `shutdown`, ..., with
  QUIC's error code; flows and bytes carried; and the path to the client:
  `rtt_ms`, `min_rtt_ms`, packets `sent` / `lost` / `lost_pct`, `mtu`, `cwnd`,
  for QUIC also `mtu_changes`, `congestion`, `pto`, `paths`, and `sent_large` /
  `lost_large`: the packets above 1252 bytes among those sent and lost),
  `failed` (a handshake that did not complete), `path` (the client's address
  changed), `stalled` (QUIC: what was sent has gone unacknowledged for over
  3 s; `stall_ms` on later lines is the longest such time) and, with
  `APPLE_RELAY_DEBUG`, `progress`.

Reading it: the phone did not get the bytes when `down_sent` is below
`bytes_down` or `down_wait_ms` is large (its stream stopped taking data), or,
with both equal, when the connection's line shows loss, `pto` or a `close` of
`idle_timeout` / `ping_timeout` (sent, never acknowledged); a destination that
never answered has no `first_byte_ms`; `closed_by` names who gave up. On
HTTP/3, a path that drops packets by size shows `lost_large` close to `lost`
(the small packets arrive) with an `mtu` above what the path takes, and a
`stalled` line; an operator that limits or drops the relay's UDP loses small
and large packets alike; `failed` lines with `handshake_timeout` and no `open`
mean the first full-size packets never arrived.

Settings to check first (the capture's "relay settings" block shows them):

* `RELAY_UDP_REFUSED` must be the router's FakeIP range (`198.18.0.0/15`, the
  default). With `off`, an app that tries QUIC first (Instagram profiles and
  Reels) is not refused and waits instead of going to TCP: other sites load,
  these do not.
* `RELAY_TRANSPORT` should be `http2+http3` (the default). A profile keeps the
  relay addresses it was downloaded with: after changing
  `APPLE_RELAY_TRANSPORT`, run `docker compose up -d apple-relay web`
  and install the profile again on each phone. Before installing, remove a
  profile whose device was deleted: while it is active the phone does not
  reach the server for the new certificate (`NSURLErrorDomain -1004`).
* `RELAY_CLIENT_CERTS` must stay `request`: with `off` every one-device
  profile is refused (`authorization_denied`).

### HTTP/3 and HTTP/2 straight to this server

The relay serves both transports itself, with its own certificate, on one port
number: HTTP/3 on UDP 8443, HTTP/2 over TLS on TCP 8443. Every relay profile
lists HTTP/3 first and HTTP/2 as the fallback, at the same address with the
same credential, so a device uses HTTP/3 and falls back to HTTP/2 when UDP does
not get through. Profiles installed before keep working (same address); a
device gets HTTP/3 when its profile is downloaded again. The gateway's Traefik
is no longer in the relay's path (its plain backend on 8444 stays open, for a
gateway still forwarding TCP 8443).

1. **The certificate**, issued and renewed by the `relay-cert` service: lego,
   the ACME client inside Traefik, with the DNS challenge at your DNS provider
   and the same service account as the gateway's Traefik. Put in `.env` (the
   values of the gateway's `.env`):

   ```shell
   RELAY_CERT_DOMAIN=relay.example.com      # the relay URL's hostname
   ACME_EMAIL=you@example.com
   ACME_DNS_PROVIDER=selectelv2
   SELECTELV2_ACCOUNT_ID=...
   SELECTELV2_PROJECT_ID=...
   SELECTELV2_USERNAME=...
   SELECTELV2_PASSWORD=...
   ```

   then `sudo docker compose up -d relay-cert` and watch
   `sudo docker compose logs -f relay-cert` until it says "handed to the
   relay". It checks twice a day and renews when a third of the lifetime is
   left; the relay loads the new pair within 30 seconds, without a restart.
   lego's account and certificates live in `data/config/acme/` (part of backups).
   Another DNS provider: set `ACME_DNS_PROVIDER` to its lego code and add its
   variables to the `relay-cert` service in `docker-compose.yml`. Without
   `RELAY_CERT_DOMAIN` the service stays idle and `data/relay-tls/` can be filled
   by hand (`fullchain.pem`, `privkey.pem`, owned by UID 65532, mode 0600).
2. **The router**: forward **TCP and UDP 8443** to this server. The relay URL
   does not change.
3. **This host**: QUIC wants larger socket buffers than Linux allows by
   default: `sudo sysctl -w net.core.rmem_max=7500000 net.core.wmem_max=7500000`
   (and the same two lines in `/etc/sysctl.d/`). A host firewall must let in
   TCP and UDP 8443.

**Packet size on HTTP/3.** The relay's QUIC packets to a device start at 1280
bytes of UDP payload (an IPv4 packet of 1308 bytes; 1328 as IPv6 for a phone
behind its carrier's NAT64), and path MTU discovery raises that to at most 1452
with probe packets. A path that takes less than the starting size and sends no
ICMP message about it carries the small packets only: the handshake fails and
the device uses HTTP/2 (TCP, where the device names its segment size). Nothing
lowers the size again while the device keeps its address, so a path that gets
smaller under an open connection stalls its larger answers (quic-go has no
black-hole detection). The log shows both: the connection's `mtu`, `lost` and
`pto`, and flows whose `bytes_down` stay above `down_sent`. Two settings in
`.env`, both empty by default: `APPLE_RELAY_QUIC_INITIAL_PACKET` (1200-1452)
is the starting size - 1200 fits every path QUIC may use at all, at the price
of UDP flows that cannot carry a 1200-byte QUIC packet of an app until
discovery has raised the size; `APPLE_RELAY_QUIC_MAX_PACKET` turns discovery
off and keeps the packets at one size (the starting size, or this value when
no starting size is set), e.g. `1280`: about a tenth more packets than at
1452, and no dependence on the path staying as large as it was.

The **Relay** page shows which listeners are open (HTTP/2 direct or through the
gateway), the certificate's names and days left, and every relay session shows
`h3` or `h2`. `APPLE_RELAY_HTTP2_TLS_BIND=off` sends HTTP/2 through the gateway
again (TCP 8443 forwarded to the gateway, as before 2.5);
`APPLE_RELAY_TRANSPORT=http2` or `http3` alone still work as before.
`APPLE_RELAY_DNS=1` adds DNS settings to new profiles (see "The phone's own
DNS" above).

### One device per profile

With **Settings → Apple relay → Each new profile works on one device only**,
every relay download (client page, one-time link, email, Telegram bot) is a
new *device*, and a copy of the file works nowhere else:

* The profile carries an ACME payload (`com.apple.security.acme`) with a
  one-time code and `HardwareBound`: while it installs, the device makes its
  own key in the Secure Enclave and fetches a certificate from this server at
  `<link address>/acme/` (`OVPN_PROFILE_BASE_URL`; the reverse proxy sends it
  here from anywhere). The relay payload logs in with that identity
  (`PayloadCertificateUUID`) and the credential `device:<id>`.
* A code gives one certificate. A second device installing the same file is
  refused, and iOS installs nothing of the profile ("forbidden"). The same
  device asking again (a dropped connection) gets the same certificate.
* The relay asks every direct TLS connection (HTTP/2 and HTTP/3) for a client
  certificate and gives its SHA-256 to the policy service, which accepts
  `device:<id>` only with that device's certificate: the header copied out of
  the file opens nothing.
* Each device takes one of the client's configs (*Configs per client*, 2 by
  default, shared with Xray keys); with none left, a download or an install is
  refused with a message to ask the administrator. A profile that is not
  installed within 7 days expires.
* The client page lists the devices (installed, waiting, revoked) with when
  each was last seen; **Remove** stops one. Installing a new profile on the
  same phone takes a new slot: remove the old device. **Revoke relay access**
  stops all of them.
* **Remove devices not seen for N days** (default 30, 0 = never): a device that
  has not used the relay for that long (never seen: since its install) is removed
  as with **Remove**, hourly. iOS tells the server nothing when a profile is
  deleted, so not being seen is the only sign; a phone switched off that long is
  removed too and can download a new profile.
* Profiles installed earlier (one shared credential) keep working until you
  **Revoke** them in the same list. A device-bound profile has the same
  identifier as the client's earlier profile, so installing it replaces that
  one on the phone.

Tested on iOS 18.7 (`tests/iphone/`). It needs the relay's own TLS (TCP/UDP
8443 straight to this server): through the gateway's TLS termination
(port 8444) no device certificate arrives, so bound profiles cannot log in
there. Switching it on checks first that the signer accepts such profiles and
that `<link address>/acme/directory` answers. `RELAY_CLIENT_CERTS=off` stops the relay
asking for certificates (bound profiles then cannot log in).

## Traffic by podkop section

If the LAN router runs [podkop](https://github.com/itdoginfo/podkop) with
`podkop-agent` 0.27 or newer, the UI counts each client's traffic per podkop
section (youtube, meta, main, ...), for OpenVPN and the Apple relay alike:
**Traffic by section** on the Statistics page and on a client's Traffic tab, for the
chosen period.

How it works. podkop sends a section's names to FakeIP addresses
(`198.18.0.0/15`) and its address lists to sing-box; everything else leaves
directly. This server knows who opened each connection and how many bytes it
carried; the router knows which section a destination belongs to:

* OpenVPN: the container writes the end of every VPN client's connection with
  its bytes to `log/flows.log` (conntrack). The client is the one that had that
  VPN address at the time.
* Apple relay: every finished relay connection is saved with the name the
  device asked for and the address the relay connected to.
* Every 30 s the UI asks the router about the new destinations, over SSH with
  its own key, which may run nothing but `podkop-agent sections`. The router
  answers only about the names and addresses it is asked about.

Setup:

1. On this server's host, turn on connection accounting (a host setting in
   host network mode, like IPv4 forwarding):
   `sudo sysctl -w net.netfilter.nf_conntrack_acct=1 net.netfilter.nf_conntrack_timestamp=1`,
   and put `net.netfilter.nf_conntrack_acct = 1` and
   `net.netfilter.nf_conntrack_timestamp = 1` into
   `/etc/sysctl.d/99-openvpn.conf`. The first gives the byte counts; the second
   says when each connection began, which tells apart two clients that had the
   same VPN address one after the other.
   The OpenVPN container warns in its log while it is off.
2. **Settings → Router**: enter the router's SSH address (`root@192.168.1.1`)
   and **Save**. The card then shows one command: paste it into the router's
   terminal (SSH as root), once. It adds this server's key to
   `/etc/dropbear/authorized_keys` as
   `restrict,command="/usr/bin/podkop-agent --sections-only" ssh-ed25519 AAAA... openvpn-server-sections`,
   a key that can run nothing but the section lookup. **Test** shows how many
   sections and address ranges the router reports.
   The key lives in `config/router/` (not in git, included in backups).
   From then on the server asks the router by itself, at least every 5
   minutes: the card shows whether it answers and the agent's version, and
   the event log records when the router stops answering and when it is back.
   The key lives in `config/router/` (not in git, included in backups).

What the numbers mean:

* **Direct**: traffic that did not go through podkop.
* **Through podkop, section unknown**: through podkop, but the router had not
  seen the name (a connection too short for its 15-second look at sing-box,
  to a name nobody else used), or the router was rebooted before the answer
  (FakeIP addresses are handed out again after a reboot), or it did not answer
  for an hour. The card shows the share of such traffic.
* Totals per section are kept for good (per hour for 90 days, then per day).
  The domains behind them are kept for **7 days**.
* Not counted: connections that started before accounting was switched on,
  IPv6, and podkop's separate Discord voice ports (they count as direct).
  LAN destinations of full-access OpenVPN clients count as direct.

Leave the router address empty to switch the counting off.

## Sign-in

Only administrators sign in, at `/` on the website hostname. Clients have no
web account: they get their profiles from the Telegram bot (below), from a
one-time link (**Share link**) or by email (**Send by email** on the client
page, or *Отправить ссылки на почту* in the bot). Client accounts from
earlier versions are deleted on the first start of 3.0. Through the reverse
proxy, sign-in answers only the trusted networks; on a link hostname with
`X-OpenVPN-Portal-Only: 1` nobody can sign in.

## Email

**Settings → Email**: the SMTP server, port, encryption (STARTTLS, TLS or
none), login and sender; the password is write-only. **Send test message**
checks it. **Send by email** on a client page sends one-time links for the
chosen profiles (OpenVPN, Apple relay, Xray) valid for 72 hours by default,
plus a link to the Telegram bot while the client has not linked an account.
Each link works once.

## First use of a key

The UI notices the first connection of each key: an OpenVPN certificate (a
renewed certificate is a new key), an Apple relay credential or device, and
an Xray key. It writes `key_first_used` to the event log and sends a message
to the owner's chat and to the bot admin who added the client. It looks every
30 seconds. On the first start of 3.0 the keys already used (and all existing
Xray keys) are recorded without messages.

## Xray (3x-ui)

The `xui` service runs [3x-ui](https://github.com/MHSanaei/3x-ui) (Xray with a
panel) next to OpenVPN and the relay, for networks where OpenVPN is blocked.
The UI gives clients their own Xray keys on one inbound, one key per issued
link, and takes them away with the certificate.

1. `sudo docker compose up -d xui`, then `sudo docker compose logs xui`: the
   first start prints the panel login and its random path once. The web UI
   serves the panel at `https://<website hostname>/<panel path>/` (WebSockets
   included) to the trusted networks, and as **3x-ui ↗** in the sidebar; the
   panel keeps its own login. It listens on `XUI_LISTEN` (default `127.0.0.1`,
   port `XUI_PORT=2053`); `0.0.0.0` also opens it on the LAN.
   Its subscription server is switched off at the first start.
2. In the panel, add an inbound: VLESS, TCP, security REALITY (pick a target
   with *Scan*, generate the keys), on a free port such as 8445. Forward that
   TCP port on the router to this server.
3. In this UI, **Settings → Xray**: tick *Offer Xray keys*, choose the inbound,
   Save.

Clients then get a key from **Share link** (profile *Xray*) or the bot's
**Xray** button, and you from **New Xray key** on the client page. The one-time
page shows the `vless://` key and its QR code once; it goes into v2RayTun,
Streisand, v2rayNG or Hiddify. The key carries the public host of profiles
(Settings) and the inbound's port.

Every issued link is a new key (its own 3x-ui client, `<name>~<suffix>`), meant
for one device, and takes one of the client's configs (below). The client page
lists the keys: **Show** gives a key again, **Remove** ends it. A key is text
and can be copied to another device; separate keys let you see and end each
one in the panel.

* Clients made by this UI have the comment `openvpn-ui` in 3x-ui; clients you
  add in the panel yourself are left alone.
* A key ends with the certificate: revoking, deleting or creating a client
  again under its name removes its 3x-ui client at once, and an hourly check
  removes what is left and moves end dates after renewals.
* Xray gives internet only, for full-access clients and guests alike: a
  routing rule (`ruleTag` `openvpn-ui-no-lan`, kept right after 3x-ui's own
  `api` rule) sends private ranges, the pushed routes and every network of this
  host to `blocked`. Use OpenVPN for the LAN.
* Traffic per client is in the 3x-ui panel; the charts of this UI count
  OpenVPN and the relay.
* `data/xui/` holds 3x-ui's database and the UI's API token (`openvpn-ui.json`); it
  is in the backups. Delete `data/xui/openvpn-ui.json` to have a new panel login
  and token made at the next start.

## Configs per client

A client has one number of configs: device-bound Apple relay profiles and Xray
keys together. **Configs per client** in Settings → Apple relay is the default
(2); the client page has the client's own number (empty = the default) and
lists what is in use. OpenVPN is not counted (`OVPN_MAX_DEVICES` caps its
connections).

* A relay profile holds its place from the download on, until it is installed,
  removed, or expires unused after 7 days. An Xray key holds one from the moment
  it is issued. Removing a device or a key frees the place.
* With every place taken, a new download, key or one-time link is refused: the
  UI says so, the bot and the one-time page tell the person to remove one in
  the bot's **Мои устройства**. A profile downloaded earlier does not install
  either.
* Relay profiles without device binding (one shared credential) are not
  counted: they are not tied to devices. Revoke them on the client page.
* The single Xray key a client had before 2.11 stays valid and counts as one.

## Telegram bot

Clients get access themselves from a Telegram bot: a one-time link to their
OpenVPN profile, Apple relay profile (when relay profiles are on) or Xray key
(when Xray is on), their status and their devices.

1. Create a bot with [@BotFather](https://t.me/BotFather) (`/newbot`) and
   paste its token in **Settings → Telegram** (or set `OVPN_TELEGRAM_BOT_TOKEN`
   in `.env`; a token saved in the UI wins). Send `/start` to the bot from your
   own account: it answers with your Telegram ID; enter it there as *Your chat
   ID* and press *Send test message*. Access requests from people the bot does
   not know, and newly linked accounts, are sent to that chat. The server needs
   outgoing HTTPS to `api.telegram.org` (`curl -sI https://api.telegram.org`).
   The bot polls; no port is opened. One token = one running UI: a second copy
   polling the same token makes both fail with "Conflict".
2. On a client page, **Telegram**: enter the person's Telegram
   username and tell them to open `t.me/<your bot>` and press Start.
3. The first message from that username links its Telegram account to the
   client. From then on only that account gets answers, even if the username is
   later changed or taken by someone else. A new username from the admin
   unlinks the old account.

The bot answers only private chats and only linked accounts, at most 20 links
an hour per account. Links work once and for one hour; they need the link
address (see [One-time profile links](#one-time-profile-links)). Everything the bot does is in the event log
with the actor `telegram`.

The bot keeps **one menu message** per chat. A button under it changes that
message in place (*Назад* / *Главное меню* go back); a typed command (`/start`,
`/connect`, `/devices`, `/help`, or a label of the keyboard of
2.7-2.13) sends the menu anew at the bottom and deletes the old one and the
typed message. Telegram lets a bot delete only messages of the last 48 hours:
an older menu keeps its text and loses its buttons. The first menu after the
upgrade also takes away the old keyboard. Menus are protected (no forwarding or
saving): a link shown in one leaves the chat when the person goes back.

* A person linked a moment ago starts with **setting up a device**; everyone
  else gets the main menu: "N из K" devices, a line per Apple relay device and
  Xray key (● online now, ○ not, with its name and when it was last seen),
  OpenVPN devices connected now, the access (full or guest) and its end date.
* **+ Устройство**: first *what the device is* (iPhone / iPad, Android, Mac,
  Windows, Linux / router). That picks the way to connect: Apple Relay on
  iPhone, iPad and Mac (no app), OpenVPN elsewhere; *Другие способы* lists the
  rest, Xray among them. Then up to three steps: the app (a button to the App
  Store, Google Play or the download page: OpenVPN Connect, v2RayTun, Hiddify),
  the one-time link (*Открыть ссылку*, *Скопировать ссылку*, *QR-код* - a photo
  for scanning with another device, deleted after 10 minutes) and a check: the
  bot looks at the devices online now and says whether the new one is there.
  Keys are never shown in the chat: the one-time page shows them. The relay
  profile or Xray key is named after the device picked (e.g. "Android").
* When all places are taken, the bot names the device unused the longest with
  a button to delete it, and *Попросить ещё место* asks the admin who added
  the person (below) for one more.
* **Мои устройства**: a button per relay device and Xray key, and OpenVPN. A
  device's card: type, when it was installed or issued, last seen, and
  *Переименовать* (the name is typed as an answer), *Перевыпустить* (the old
  profile or key stops at once and a link to a new one for the same device
  follows, for a lost or broken phone) and *Удалить*. Removing frees its place
  without asking you; it counts toward the 20 actions an hour and is in the
  event log (`config_removed_by_client`).
* **Помощь**: short fixes for "не подключается", "не открывается сайт",
  "медленно", how it all works, and *Написать админу*: the next message goes
  to the admin who added the person.

### Bot admins

**Settings → Telegram → Bot admins** lists Telegram accounts (by `@username`, or
by numeric ID) that add and manage users in the bot. A username gets its
account's ID on the first message, like a client's. Such an admin's main menu
counts their users and those online now and has *Мои пользователи*,
*+ Пользователь* and, when there are any, *Запросы (N)*:

* **+ Пользователь**: the person's Telegram username (and optionally a
  client name: `@ivan_petrov ivan-phone`; otherwise the username is the name),
  or only a client name without `@` for a person reached by an invite link
  alone. Then the rights: full access or guest, 30 days, 90 days or a year, and
  the number of Apple relay and Xray configs. *Создать* makes the client as the
  web UI does and sends a one-time start link (7 days) as a separate message to
  forward; with a username the person can also just write to the bot.
* The list of the users **this admin added**, two per row: ● online now,
  ○ not, ⏸ suspended, ✕ expired, then the name and places used of the limit.
  *Фильтр* cycles through all, online, without devices and suspended.
* A card for each: access, end date, Telegram link state, when the user was
  added, places in use and a line per device, with *Устройства* (delete one,
  after a confirmation; the person is told), *Выдать ключ* (a one-time link as
  a separate message to forward, for a person who does not use the bot),
  one place more or less, *Продлить* (a new certificate for 30/90/365 days
  from today, offered only when it ends later than now; the person is told to
  fetch a new OpenVPN profile), guest / full access, *Приостановить* /
  *Возобновить доступ* (as in the web UI; suspending asks first, the person is
  told both times), a new invite link and *Отозвать доступ* (after a
  confirmation).
* **Requests**: a request for one more place arrives as a message with
  *Разрешить* / *Отказать*, a message from a user with *Готово*; the answer is
  written into that message and the person hears it. *Запросы* lists the open
  ones. A request goes to the admin who added the user while that admin is
  listed and has written to the bot, otherwise to your chat.
* That admin also hears when a user of theirs links Telegram or installs a new
  device.

Your own chat (*Your chat ID*) manages every client the same way, and an access
request from an unknown account arrives there with an *Добавить* button. Bot
admins act through the same code as the web UI; the event log names them as
`telegram:@username`. Removing an admin keeps the clients they added. The users
list has *Поиск* (part of a client name or Telegram username).

### The owner's chat

Your chat (*Your chat ID*) also gets what only the server's owner does:

* **Main menu**: OpenVPN, Apple Relay and Xray working or not (the relay and
  Xray only when set up), what is connected now over each, users, users online
  and bot admins - above your own devices when your account is a client too
  (a bot admin who is a client sees their users' count the same way). Typed
  answers (search, a new admin, a broadcast) are read in a private chat only.
* **Сервер**: the same per part, traffic today, the version, and *Перезапустить
  OpenVPN* / *Перезапустить Xray* (through the web UI's restart and 3x-ui's
  `restartXrayService`). A restart asks first; the confirmation works once and
  for two minutes.
* **Alerts**: when a part has not worked for a minute, the chat gets one
  message, with *Сервер* and *Тихо 1 ч* (no alerts for an hour), and another
  when it works again. A part with no answer yet (just after a start, or 3x-ui
  not answering) counts as unknown, not down. The state is kept in the
  database, so a restart of the UI does not repeat an alert.
* **Админы**: the bot admins (● has written to the bot, ○ not yet) with their
  users and limit; *+ Админ* takes `@username` or a numeric ID, as Settings
  does. An admin's card sets the **limit of users** they may add (5, 10, 20, 50
  or none; any number through `PUT /api/telegram/admins/{id}`), lists *their
  users* and removes the admin. A revoked user frees a place; an admin at the
  limit is told to ask you.
* **Рассылка**: one message to all users, users with Xray keys, users with
  Apple relay devices, or one admin's users - those with a linked Telegram and
  working access (not expired, revoked or suspended). The bot shows the text
  and the number of recipients before *Отправить*; it sends about 20 a second,
  one broadcast at a time, and reports how many were delivered (a person who
  blocked the bot counts as not delivered).
`/add <name> @username` (full access, the usual validity) still works from your
chat and from bot admins.

## Upgrading to 4.0

4.0 changes the layout of the checkout: the code moves into `services/` and
`scripts/`, the server's state (PKI, profiles, configuration, 3x-ui, logs,
backups) into `data/`. The web UI's service is now `web` (container
`access-web`), the images are `access-openvpn`, `access-web`, `access-relay`
and `access-signer`. Nothing else changes: installed profiles, `.env`, the
database and the Compose project stay.

`scripts/move-to-data.py` moves the state; it only renames entries inside the
checkout, never overwrites, and can be run again. Run it with the stack
stopped and **before** `git pull`, which then goes through cleanly:

```shell
cd ~/openvpn-server &&
sudo docker compose --profile profile-signing down &&   # the signer too, if it runs here
git fetch &&
git show origin/main:scripts/move-to-data.py > /tmp/move-to-data.py &&
sudo python3 /tmp/move-to-data.py --repo "$PWD" &&     # --dry-run first to see the list
git pull --ff-only &&
python3 scripts/setup-env.py &&
sudo docker compose up -d --build --remove-orphans
sudo docker compose --profile profile-signing up -d --build profile-signer   # if the signer runs here
```

The helper also points `APPLE_RELAY_TLS_DIR=./relay-tls` in `.env` to
`./data/relay-tls`, and, when the database volume belongs to a Compose project
of another name than `openvpn-server`, adds `COMPOSE_PROJECT_NAME` to `.env` so
the database is found. Compose refuses to start while `data/` is missing
instead of creating empty folders. Old image tags (`openvpn-server`,
`openvpn-ui`, `openvpn-apple-relay`) can be removed with `docker image rm`
afterwards.

## Upgrading to 3.0

3.0 removes the clients' website (personal portal, portal passwords, guest
portal listener and guest links). Client web accounts are deleted on the first
start; installed OpenVPN, relay and Xray profiles keep working.

```shell
cd ~/openvpn-server && git pull --ff-only
# .env: OVPN_PROFILE_BASE_URL=https://access.<domain>, RELAY_PROFILE_SIGNING_TOKEN, XUI_LISTEN=127.0.0.1
sudo docker compose up -d --build
sudo docker compose --profile profile-signing up -d --build profile-signer   # signer on this server
```

Then:

1. On the LAN at `http://<this server>:8080`, **Settings → Network**: the
   website hostname (`access.<domain>`), **Gateway addresses** = the proxy's
   source address only (`/32`), and **Trusted networks** (your LAN, the VPN
   subnet). Until both are set, the proxy gets only the links.
2. Reverse proxy: that one hostname to the UI, open to the internet. The 3x-ui
   panel is now served by the UI at its path: drop any separate route to port
   2053.
3. **Relay → Profile signing**: `http://127.0.0.1:8085/internal/relay-sign`
   and the token.
4. **Settings → Email** for *Send by email*.

The Traefik gateway's portal entrypoint, guest links and signer are no longer
used; switch the gateway off once the new routes work.

## Upgrading to 2.10

Nothing changes until you switch on one device per profile. To use it:

1. On the gateway: Traefik 1.4.0 (`git pull`, `./manage setup`, then
   `sudo docker compose --profile profile-signing up -d --build`). If your
   `.env` there pins `PROFILE_SIGNER_SOURCE`, delete that line or set it to the
   revision in `.env.example`.
2. Here: `git pull && sudo docker compose up -d --build`.
3. **Settings → Apple relay → Each new profile works on one device only**, save.

## Upgrading to 2.5

```shell
cd ~/openvpn-server && git pull --ff-only
# .env: RELAY_CERT_DOMAIN, ACME_EMAIL and the DNS provider's credentials (see below)
sudo docker compose up -d --build
sudo docker compose logs -f relay-cert     # until "handed to the relay"
```

In this order: deploy 2.5 first, check that the Relay page shows HTTP/2
"direct" and the certificate, and only then forward TCP 8443 from the router
to this server (UDP 8443 already comes here for HTTP/3). Forwarding TCP 8443
here before 2.5 runs cuts off every HTTP/2 profile. The DNS provider's values
are the ones in the gateway's `.env`: copy those lines over as they are. Profile
signing stays on the gateway (its signer reads the gateway's certificate); the
gateway is out of the relay's data path, not out of the picture. See
[HTTP/3 and HTTP/2 straight to this server](#http3-and-http2-straight-to-this-server).

## Upgrading to 2.4

```shell
cd ~/openvpn-server &&
sudo ./backup.sh &&                        # the new database layout cannot go back to 2.3
git checkout main && git pull --ff-only &&
sudo sysctl -w net.netfilter.nf_conntrack_acct=1 net.netfilter.nf_conntrack_timestamp=1 &&
printf 'net.netfilter.nf_conntrack_acct = 1\nnet.netfilter.nf_conntrack_timestamp = 1\n' |
  sudo tee /etc/sysctl.d/99-openvpn.conf &&
sudo docker compose up -d --build          # OpenVPN clients reconnect once
```

The database is upgraded on the first start; installed OpenVPN and relay
profiles keep working. `git checkout main` is needed once, only on a checkout
that was switched to a test branch. The two host settings are for
[Traffic by podkop section](#traffic-by-podkop-section), which also needs
podkop-agent 0.27 on the router and **Settings → Router** here.

## Upgrading to 2.3

```shell
cd ~/openvpn-server &&
git pull --ff-only &&
sudo docker compose up -d --build          # all images change; OpenVPN clients reconnect once
```

The database is upgraded on the first start (traffic gets a source, relay
sessions recorded so far are added to the traffic charts). Installed OpenVPN
and relay profiles keep working. If your `.env` was copied from an older
`.env.example`, delete its `APPLE_RELAY_MAX_FLOWS`, `..._PER_CLIENT`,
`..._MAX_H2_STREAMS` and `APPLE_RELAY_TRANSPORT` lines to get the new defaults.
The gateway needs no change. HTTP/3 is optional, see
[HTTP/3 and HTTP/2 straight to this server](#http3-and-http2-straight-to-this-server).

## Upgrading to 2.0

2.0 moves the UI's state from SQLite to PostgreSQL and adds the Apple relay
and a guests' portal (removed in 3.0). From 1.x (or 2.x):

```shell
cd ~/openvpn-server &&
git pull --ff-only &&
scripts/upgrade.sh --sudo-docker &&       # PostgreSQL, UI, relay; OpenVPN keeps running
sudo docker compose up -d --build          # new OpenVPN image: guest firewall (clients reconnect)
```

`scripts/upgrade.sh` generates the PostgreSQL passwords in `.env`, builds the
images, stops the UI and relay, imports `data/db/openvpn-ui.db` in one verified
transaction (row counts checked, nothing merged into a non-empty database) and
starts the new services. On failure it rolls back and restarts the previous
containers; the SQLite file is never changed and stays as a recovery copy. Keep
`.env` together with the `postgres-data` volume and never run
`docker compose down -v`.

Then use **Save and restart VPN** in **Settings → Network**.

If `git pull` failed half-way on permission errors, `scripts/recover-checkout.py`
repairs the checkout without touching keys, databases or `.env`:

```shell
cd ~/openvpn-server &&
helper=$(mktemp /tmp/ovpn-recover.XXXXXX) &&
curl -fsSL https://raw.githubusercontent.com/dkagramanyan/openvpn-server/main/scripts/recover-checkout.py -o "$helper" &&
python3 "$helper" --repo "$PWD" --repair-permissions
```

It fixes ownership of code and Git metadata with sudo, stashes only the
conflicting code changes and fast-forwards `main`; its records stay under
`.git/openvpn-recovery/`.

## Layout

```
docker-compose.yml   the stack; .env next to it holds its settings and secrets
services/
  openvpn/           OpenVPN image: entrypoint, CLI scripts (bin/), defaults/ for data/
  web/               web UI (Python/FastAPI), the Telegram bot and the relay-policy service
  relay/             Apple Network Relay (Go)
  signer/            profile signer (service profile-signer, or on a Traefik gateway)
  relay-cert/        the relay's certificate (lego)
  xui/               3x-ui start script
  postgres/          database role setup (application and read-only policy logins)
scripts/             host scripts: setup-env.py, move-to-data.py, backup.sh, upgrade.sh, ...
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
  db/                  retained legacy SQLite source / restored PostgreSQL dumps
  backups/             daily backup archives written by the UI
  log/                 openvpn.log, openvpn-status.log, oath.log
```

`scripts/setup-env.py` creates `data/` and writes `server.conf` and
`config/client.conf` from `services/openvpn/defaults/`; the OpenVPN container
adds `fw-rules.sh` and `config/easy-rsa.vars` on its first start. Paths in this
README without `data/` (`server.conf`, `pki/`, `clients/`, ...) are inside it.

## Host networking

All three containers run in the host's network namespace. Nothing is published, so
there is no port mapping to keep in sync:

| | Where it comes from |
|---|---|
| VPN ports | the `local` lines in `server.conf`, bound directly on the host |
| Web UI | host port `8080` |
| Apple relay backend | host TCP port `8444`, reachable by the trusted proxy |
| Management interface | `127.0.0.1:2080` on the host, behind a generated password |

Consequences worth knowing:

* **IPv4 forwarding must be enabled on the host.** The kernel rejects
  per-container network sysctls in this mode, so the container cannot set it:
  `sudo sysctl -w net.ipv4.ip_forward=1` (the Docker daemon normally enables it
  already). The entrypoint refuses to start otherwise and says so.
* **The host firewall now applies to incoming connections.** This is the one
  thing that catches people out. A published Docker port is reached through
  DNAT and the `FORWARD` chain, which is why it is famously unaffected by
  `firewalld` or `ufw`. A host-networked service is reached through `INPUT`,
  where those rules do apply, so the VPN port and the UI port have to be
  opened explicitly. With firewalld:

  ```shell
  sudo firewall-cmd --permanent --add-port=1197/udp   # the "local" lines of server.conf
  sudo firewall-cmd --permanent --add-port=1196/tcp
  sudo firewall-cmd --permanent --add-port=8080/tcp   # web UI
  sudo firewall-cmd --permanent --zone=trusted --add-interface=tun0
  sudo firewall-cmd --reload
  ```

  With ufw: `sudo ufw allow 1197/udp`, `sudo ufw allow 1196/tcp` and `sudo ufw allow 8080/tcp`.
* **The other firewall rules are the host's rules.** MASQUERADE, the
  guest-subnet `DROP`s and, with `OVPN_STRICT_FORWARD=1`, the `FORWARD` policy
  `DROP` are applied to the host (that policy is Docker's own default). Set
  `OVPN_STRICT_FORWARD=0` to leave the policy alone.
* `tun0` and the routes appear on the host, and OpenVPN sees real client
  addresses instead of the Docker bridge.
* Ports `8080` and the VPN port must be free on the host, and
  `127.0.0.1:2080` is reachable by anything running there, not only by these
  two containers. The management password file is `data/config/management.pw`
  (mode 600).

## The public address and the TCP fallback

OpenVPN listens on UDP and TCP at the same time (OpenVPN 2.7 multi-socket):

```
proto udp
local * 1197 udp     # fast, tried first
local * 1196 tcp     # for networks that block or mangle UDP
```

Every profile gets one `remote` line per socket, UDP first, and
`server-poll-timeout 10`: a client that gets no answer over UDP within 10 s
switches to TCP by itself, with the same certificate and the same VPN address.
Both ports must be forwarded by your router. Adding or removing a `local` line
in `server.conf` rewrites the profiles' `remote` lines to match.

| | Set in | Meaning |
|---|---|---|
| `local * <port> <proto>` | `server.conf` | what OpenVPN binds on the host |
| `remote <host> <port> <proto>` | host: **Settings** or `OVPN_PUBLIC_HOST`; port per protocol: **Settings** | what clients dial |

The public port defaults to the listening one; change it under Settings only
when a router forwards a different public port (the Overview flags the
difference, because it is legal but usually a mistake). The protocols cannot
differ that way, so they always follow `server.conf`. Changes to the `local`
lines take effect on a plain restart: `docker compose restart`.

Environment variables of the `openvpn` service:

| Variable | Default | Purpose |
|---|---|---|
| VPN and guest subnet | From `server.conf` (guests: its upper half) | set in Settings → Network |
| `OVPN_EGRESS_IFACE` | default-route interface | interface used for MASQUERADE |
| `OVPN_STRICT_FORWARD` | `1` | only VPN-originated traffic and replies are forwarded |
| `OVPN_MSS` | `1320` | TCP MSS clamp for tunnel traffic; `0` = off |
| `OVPN_TCP_CONGESTION` | `bbr` | TCP congestion control the host should use (relay over HTTP/2, OpenVPN over TCP); empty = leave the host's. If the container cannot set it, the log gives the host command |
| `OVPN_MAX_DEVICES` | `10` | connections one certificate may have at the same time; `0` = no limit |
| `OVPN_LOG_STDOUT` | `1` | mirror openvpn.log to `docker logs` |
| `OVPN_LOG_MAX_BYTES` | 10 MiB | rotate openvpn.log (checked every minute) above this size |
| `OVPN_CRL_RENEW_DAYS` | `30` | regenerate the CRL when it expires within this many days |

`.env` (see `.env.example`): `OPENVPN_ADMIN_USERNAME`, `OPENVPN_ADMIN_PASSWORD`,
`OVPN_PUBLIC_HOST`, `OVPN_PROFILE_BASE_URL`, `OVPN_BACKUP_RECIPIENT`,
`OVPN_UI_SECURE_COOKIES`, `OVPN_UI_BIND`, `OVPN_UI_TRUSTED_PROXIES`.

Environment variables of the `web` service for backups:
`OVPN_BACKUP_KEEP` (14 archives; `0` = no backups), `OVPN_BACKUP_DIR`
(`/etc/openvpn/backups`) and `OVPN_BACKUP_RECIPIENT` (see [Backup](#backup)).

## Web UI

OpenVPN and the Apple relay are two ways in for the same clients, and the
pages count them together: traffic, sessions, "online" and "last seen" cover
both, with the split shown next to each number.

* **Periods** - today, yesterday, this week (from Monday), this month, last
  month, all, or two dates of your choice, in the browser's time zone. The
  exact start and end are printed under the buttons.
* **Overview** - **Needs attention**: errors first (management interface
  unreachable, profile host, TLS key, CRL, static IPs, 2FA secrets, the traffic
  collector, a service down), then warnings (expiring client, CRL, server and CA
  certificates, no recent backup, many rejected attempts), each with one
  action; the sidebar shows their count on every page. **Services**: OpenVPN,
  Apple relay, relay policy, PostgreSQL, Xray and the Telegram bot (with the
  time of its last poll). **Connected now**: the clients connected over either
  channel, with a disconnect button.
* **Statistics** - *online now*: clients (not connections) with an OpenVPN
  connection or an open relay connection; download, upload and throughput;
  traffic over the period (CSV export) and top clients, for both channels or
  one; busiest hours (weekday and hour, last 7 days); throughput in the last
  hour; active clients per day (last 14 days); traffic by channel; traffic by
  podkop section; rejected connection attempts of the last 24 h. Xray traffic
  is not recorded.
* **Clients** - state (online and over what, valid, expiring, expired,
  revoked), expiry, last seen, **devices** (connected now: OpenVPN
  connections, Apple relay devices with an open connection, Xray keys with
  recent traffic as 3x-ui reports it; under them the relay devices and Xray
  keys the client holds, "N of K"), traffic in the period, session count.
  Filters (online, needs renewal, never connected, guests, suspended, and more)
  are links (`#/clients?filter=never`); **Save view** keeps a filter, sort and
  search in the sidebar (in this browser). Tick clients for bulk renew, guest
  or full access, suspend and revoke. A client's page has tabs: **Overview**
  (its OpenVPN profile, relay devices and Xray keys, recent activity, note),
  **Traffic**, **Sessions** (one list of its OpenVPN visits and relay
  sessions), **Relay flows** (every finished relay connection of the last 7
  days with time, destination, result, duration and bytes, with a destination
  filter) and **History**; the side rail sends a profile and holds access, 2FA,
  static IP, config limit, the certificate and a folded danger zone.
  **New client** takes the name, note, access (full or guest), the profiles to
  send and, under Advanced, validity, static IP, key passphrase, 2FA and config
  limit, then delivers them by the Telegram bot, one-time links, email or a
  download in one step. Download the `.ovpn` profile (always regenerated from the current
  template) or share it with a one-time link and QR code, switch between full
  access and guest, show the 2FA QR code and rejected connection attempts,
  disconnect, suspend, renew, revoke, delete. **Suspend** shuts every way in
  and removes nothing: OpenVPN sessions end at once, open relay connections
  within seconds (the relay checks them every 5 s), Xray keys as soon as 3x-ui
  switches them off, and one-time links go. **Resume** brings it all back
  without new profiles or keys.
* **Sessions** - OpenVPN and relay sessions in one list (filter by either);
  for OpenVPN every connection with duration, source address, protocol
  (UDP or the TCP fallback), device (platform and client version), VPN IP,
  bytes and how it ended: *left* (the client said goodbye), *timed out* (it
  vanished), *closed* (a TCP connection ended). Reconnects of one client from
  one address at most 15 minutes apart are shown as one *visit*; untick
  **Merge reconnects** to see every connection. **Connection quality** sums it
  up per client for the selected range: sessions, median length, share under a
  minute, endings, share over TCP. See [Phones](#phones-many-short-sessions).
* **Server** - OpenVPN version, management status, PKI expiry dates, CRL
  regeneration, 2FA enforcement switch, control channel key (shared or per
  client), editors for `server.conf`,
  `client.conf` and easy-rsa vars (a `.bak` is kept), restart button, log
  viewer (openvpn.log, 2FA log, status file), backup status with a **Back up
  now** button, and the audit log (what admins did; VPN connections are
  sessions, not audit events).
* **Settings** - public address for profiles (host and a port per protocol;
  the protocols follow `server.conf`), admin password, theme.

Traffic is read every 5 s from the status file OpenVPN writes (`status ... 5`,
`status-version 3`; a management `status` command would be logged on every
poll), falling back to the management interface when there is none. Relay
traffic is read every 5 s from the relay's status. Both are stored per client
and source, per minute for two days, per hour for 90 days and per day forever.
The relay's connection log names the destinations a client opened (host and
port, never content) and is deleted after 7 days; tell your users.
Bytes are counted from the client's point of view: *download* is what the
server sent to the client.

Restarting OpenVPN from the UI sends `SIGTERM` through the management
interface; the container entrypoint supervises the process and starts it
again with the current `server.conf`, after rebuilding the firewall rules
from it (a changed DNS server or pushed route reaches the guest rules that
way). Revoking a certificate does not need a restart: OpenVPN re-reads the
CRL on every connection and the UI kills the active session.

Both containers repair themselves, because Docker only marks a container
unhealthy and leaves it running. The UI asks its own `/healthz` every 30 s and
exits after four failures in a row, and `restart: unless-stopped` starts a
fresh one; `/healthz` also fails when the thread that records sessions and
traffic has stopped. The entrypoint restarts an OpenVPN that stays alive but
no longer writes its status file.

History belongs to a certificate, not to a name: creating a client under the
name of an earlier one starts a new history, and the old sessions stay listed
as "name (earlier)". Renewing keeps the history (same key). Connection
attempts OpenVPN rejects (revoked or expired certificate, unknown control
channel key, wrong 2FA code, too many devices on one certificate) are read
from `log/openvpn.log` and `log/oath.log` and counted per day, client, reason
and source address.

The device, protocol and ending of a session come from `log/openvpn.log` too
(`peer info: IV_PLAT`, `IV_GUI_VER`, and the `SIGTERM[...]` / `SIGUSR1[...]`
line that ends a client instance). A connection shorter than the 5 s between
two status files is recorded from the log alone, without traffic.

### Phones: many short sessions

OpenVPN Connect on iOS and Android drops the tunnel whenever the phone sleeps
and connects again when it wakes, also for the brief wake-ups a locked phone
makes on its own. A phone therefore shows hundreds of sessions a day, most of
them under a minute, ending with *left*. That is the app's behaviour, not a
fault of the server. Two settings in the app change it (OpenVPN Connect >
Settings):

| Setting | Effect |
|---|---|
| **Battery Saver** on | the app does not reconnect while the phone is locked: far fewer sessions, but a locked phone's traffic goes around the VPN |
| **Seamless Tunnel** on | the internet is blocked while the VPN is paused or reconnecting: nothing goes around the VPN, but with Battery Saver on a locked phone is offline |

*Timed out* sessions and sessions over TCP are the ones worth a look: the
first means the client lost the network without saying so, the second that
UDP did not get through on the client's network within 10 s.

### One-time profile links

**Share link** on a client page makes a link that hands out one profile once
and expires (1 h to 7 days): the OpenVPN profile, or, when Apple relay profiles
are offered, the relay profile. The link itself (`https://.../p/<token>`)
opens a small page: *Open in OpenVPN Connect* and *Download* for OpenVPN,
*Install the profile* for the relay (open it in Safari on the device). Looking
at the page does not use the link up, so it can be sent through a messenger
that fetches links for a preview. The profile is behind
`/p/<token>/download`, once. For OpenVPN the QR code holds the
`openvpn://import-profile/https://.../p/<token>/download` form: scanning it on
a phone opens OpenVPN Connect and imports the profile. A link is spent only
when the profile was really delivered. A spent link hands out the same file
for 10 more minutes (iOS fetches a relay profile twice: Safari, then the
profile installer), without a new relay device or Xray key; then it is dead.

Links use the link address `OVPN_PROFILE_BASE_URL` (empty: `https://<website
hostname>` from Settings → Network). The reverse proxy serves that hostname
from anywhere; outside the trusted networks only `/p/` and `/acme/` answer
there (see [How the pieces fit](#how-the-pieces-fit)). Set
Settings → Network → Gateway addresses to the proxy's address, so failed
attempts are rate limited per visitor, not per proxy.

## CLI

These scripts live in `services/openvpn/bin/` and are available in both containers as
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

`rmcert.sh` deliberately never edits `pki/index.txt`: the CRL is generated
from it, and dropping a revoked entry would make that certificate valid again.

## Subnets, guests, devices and the firewall

`server 10.8.0.0 255.255.255.0 nopool` is one tunnel subnet (with
`topology subnet` OpenVPN only accepts addresses inside it):

| Addresses | For |
|---|---|
| `10.8.0.2-99` | dynamic pool (full access) |
| `10.8.0.100-127` | static IPs (full access) |
| `10.8.0.128/25` (`GUEST_SUB`) | guests: internet and the pushed DNS servers; no LAN |

One certificate may be used on several devices at once (`duplicate-cn`).
`services/openvpn/bin/client-access.sh` (`client-connect`) gives every device its own address:
each device of a guest gets a free address from the guest range, and a static
IP goes to the first device that connects while the others get a dynamic one.
Choose **Guest** in the New client dialog or on the client page; it applies the
next time a device connects. One certificate gets at most `OVPN_MAX_DEVICES`
(10) connections at a time, so a copied profile cannot fill the server; a
device over the limit is refused and listed under *Rejected connection
attempts*. Its OpenVPN client takes the refusal as final and stops trying, so
it has to be connected again by hand; raise the limit if one certificate
really serves that many devices. A device that changes network (Wi-Fi to mobile) keeps its old
connection for up to two minutes, and for that time counts twice and gets a
second address.

For guests the entrypoint allows the pushed DNS servers (see
[Guests](#guests-internet-no-lan)) and drops
everything local, including traffic to other VPN clients and to the server
host itself; the rest goes to the internet.
The rules live in the chains `OVPN-NAT`, `OVPN-INPUT`, `OVPN-FORWARD` (hooked
into `DOCKER-USER` when Docker manages the firewall, else the top of
`FORWARD`) and `OVPN-ACCEPT` (end of `FORWARD`). They are flushed and rebuilt
every time OpenVPN starts, also on a restart from the UI, and checked once a
minute: if a firewall reload on the host removed them, they are installed
again. `fw-rules.sh` runs in between; append your own rules to `OVPN-FORWARD`
there.

`OVPN-MSS` (table `mangle`) lowers the TCP segment size of connections through
the tunnel to `OVPN_MSS` (1320), so that an encrypted packet fits networks
with an MTU down to 1412 (mobile networks often carry less than 1500). OpenVPN's own `mssfix` does this only without kernel
offload: with DCO on Linux the data packets never pass through OpenVPN.
OpenVPN Connect and the Windows client clamp on their side as well; the rule
covers the clients that do not. `OVPN_MSS=0` turns it off.

Clients get the DNS server both as `dns server` (OpenVPN 2.6+, Connect 3) and
as `dhcp-option DNS` (older clients). IPv6 is routed into the tunnel as well
(a private `fd00:8::/64` exists only for that) and answered there with "no
route" (`block-ipv6`), so it cannot bypass the tunnel. With kernel offload
OpenVPN never sees those packets, so `ip6tables` chains of the same names drop
everything that arrives from that network: without them a client that ignores
the pushed `block-ipv6` could reach the server host over IPv6, guests
included.

## Control channel key

By default every profile carries the same `tls-crypt` key. The Server page can
switch to `tls-crypt-v2`: one key per client, generated into `pki/tc2/`, so a
leaked profile no longer exposes a key all clients share, and the server
drops packets from unknown clients before any TLS work. Switching changes every
profile, and after restarting OpenVPN only the new profiles connect, so hand
them out again (Share link) right after the switch. Switching back is the same
button.

## Two-factor authentication

1. Enable 2FA per client (Clients → client → *Enable 2FA*) and let the user
   scan the QR code. The profile gains `auth-user-pass`.
2. Enforce it on the Server page and restart OpenVPN. This adds
   `auth-user-pass-verify /opt/app/bin/oath.sh via-file` and
   `auth-gen-token 43200` to `server.conf`.

`oath.sh` requires the username to equal the certificate's common name,
rejects clients without an enrolled secret, accepts one time-step of clock
drift, refuses a code that was already used, and makes a client wait five
minutes after five wrong codes in a row. Attempts are logged to
`log/oath.log`. Secrets live in `clients/oath.secrets` (`name:hex`), readable
only by the unprivileged user OpenVPN runs as.

## Configuration notes (OpenVPN 2.7)

`server.conf` is the file you mount; the UI can edit it. Differences from
older setups worth knowing:

* `dh none` - ECDH is used, no DH parameters are generated.
* `tls-crypt pki/ta.key` - profiles embed `<tls-crypt>`; profiles made for a
  `tls-auth` server must be regenerated (download them again).
* `persist-key` is gone (always on in 2.7); `explicit-exit-notify` only
  affects the UDP socket.
* `push "block-outside-dns"` protects Windows clients from DNS leaks; other
  platforms log a harmless "Unrecognized option" line and continue.
* `management 127.0.0.1 2080 /etc/openvpn/config/management.pw` - keep the
  address and port, the UI depends on them. With host networking this is the
  host's loopback.
* The `local` sockets are bound directly on the host. A profile's `remote`
  line may name a different port when one is forwarded to the other, but never
  a different protocol - see [The public address](#the-public-address-and-the-tcp-fallback).
* Data-channel offload (DCO) is compiled in and used automatically when the
  host kernel provides the `ovpn` module (Linux 6.16+). It is what makes
  OpenVPN fast (several Gbit/s instead of several hundred Mbit/s), and it is
  the newer code: OpenVPN 2.7.7 has an open bug in which the whole server
  exits when the kernel drops a client at the wrong moment
  ([OpenVPN issue 1111](https://github.com/OpenVPN/openvpn/issues/1111); the
  entrypoint restarts it within 5 s and clients reconnect). If
  `docker logs openvpn | grep "exited with code"` shows such exits and a home
  line does not need the speed, add `disable-dco` to `server.conf` and
  restart. The tests in this repository run without DCO.

New PKIs use EC secp384r1 keys (`config/easy-rsa.vars`). An existing RSA PKI
keeps working; `pki/vars` inside the PKI is what easy-rsa reads.

## Backup

The UI writes an archive once a day to `data/backups/openvpn-backup-<time>.tar.gz`
and keeps the newest 14: `server.conf`, `config/`, the PKI, the profiles and
2FA secrets, static IPs, guests, `fw-rules.sh`, `docker-compose.yml`, `.env`
and a consistent PostgreSQL custom-format dump (`db/openvpn-ui.pgdump`). The Server page shows the last one
and has **Back up now**; the Overview warns when there has been none for
three days.

An archive contains the CA key, so it is readable by root only, and it sits
on the same disk as the server. Keep a copy on another machine: mount one
there (`- /mnt/nas/openvpn-backups:/etc/openvpn/backups` in
`docker-compose.yml`), or copy the directory with `rsync` from cron.

Whoever reads a copy can issue certificates for your VPN, so encrypt the
archives before they leave the server. Make a key pair with
[age](https://github.com/FiloSottile/age) on your own computer, put the
public key into `.env` and keep the private key file off the server:

```shell
age-keygen -o backup-key.txt          # prints "Public key: age1..."
echo 'OVPN_BACKUP_RECIPIENT=age1...' >> .env && docker compose up -d
```

The archives are then written as `.tar.gz.age`, and the Server page says
*encrypted*. If the key in `.env` is not a valid one, backups fail with an
error instead of being written unencrypted.

```shell
sudo scripts/backup.sh -b ~/openvpn-server ~/backup/openvpn-$(date +%F)     # a copy by hand (-y: no question)
docker compose down
sudo scripts/backup.sh -r ~/openvpn-server ~/backup/openvpn-2026-09-05      # restore that copy
sudo scripts/backup.sh -r ~/openvpn-server data/backups/openvpn-backup-20261002-080139.tar.gz   # or an archive
sudo scripts/backup.sh -i backup-key.txt -r ~/openvpn-server data/backups/openvpn-backup-20261002-080139.tar.gz.age   # an encrypted one (needs age)
scripts/upgrade.sh --sudo-docker
```

Restore database data into an **empty** PostgreSQL application database. The
helper refuses to overwrite an existing one. For disaster recovery on a new
host, clone the current repository, restore the archive, then run the helper;
it imports either the PostgreSQL dump or an older archive’s SQLite file.
Keep the old host/volume intact until recovery is verified.

## Security notes

* **The admin login** is throttled per user name and per address: after five
  wrong passwords for one name, or twenty from one address, each further
  attempt has to wait (2 s, doubling up to 5 min). The UI has no HTTPS of its
  own; keep it on the LAN or behind a reverse proxy.
* **The configuration editors** refuse to add or change a line that makes
  OpenVPN run a program, load a plugin or write to another file (`up`,
  `plugin`, `client-connect`, `script-security`, `log-append`, `status` and the
  like), in `server.conf` and in the client template, and in the easy-rsa
  variables anything but `set_var` lines for the certificate fields, the key
  type and the lifetimes. Lines already in the file stay. This keeps a stolen admin session from becoming root on the
  server or on the clients; make such changes in the files on the server.
* **What the UI container can still do**: it runs as root with only the
  capabilities to manage file ownership and permissions and with a read-only
  root filesystem, but it mounts `data/` read-write (it owns the PKI, the profiles, the
  configuration and the database). `fw-rules.sh` in the same directory is run
  as root by the OpenVPN container. The UI offers no way to write it, but a
  code-execution bug in the UI would reach it.
* **Audit log**: entries older than a year are removed; sessions and daily
  traffic are kept.
* **Dependencies**: the OpenVPN and easy-rsa tarballs are pinned by SHA-256,
  the Python packages by version and file hash (`services/web/requirements.txt`). The
  base images are pinned by tag and `apk upgrade` runs at build time, so two
  builds of one release can differ in Alpine packages.

## Development

```shell
python3 tests/run-ui.py                  # UI/migration tests with isolated PostgreSQL in Docker
docker compose build                     # rebuild application images
tests/e2e/run.sh                         # end-to-end test (needs Docker)
tests/e2e/upgrade.sh                     # a 3.0.0 server upgraded to this checkout (needs Docker)
```

The end-to-end test builds the images and runs the whole service with real
OpenVPN clients inside one Docker-in-Docker container, so its networks, tun
devices and firewall rules never touch the machine it runs on. It covers UDP
and the TCP fallback, the SQLite import, the guest rules, two devices on one
certificate, the device limit, revocation, the MSS clamp and backups (plain and
encrypted) with a restore. It runs without kernel offload. `E2E_KEEP=1` keeps
the container for a look at the UI.

More checks:

```shell
cd services/relay && GODEBUG=http2xconnect=1 go test -race ./...   # relay; TRAEFIK_BIN=<traefik> adds TLS-termination tests
python tests/relay-stack.py           # UI + policy + relay + signer + Traefik containers, device certificates
python tests/browser-settings.py      # Settings pages in Chrome with a mocked API (Playwright)
bash tests/guest-portal-network.sh    # the guest firewall rules in throwaway network namespaces
tests/relay-speed/run.sh              # relay throughput and first-byte time, HTTP/2 vs HTTP/3, at 0 / 0.1 / 1 % loss (manual)
tests/parity/run.sh                   # the relay reaches what OpenVPN reaches, per role (needs Docker)
```

`relay-stack.py` creates Docker networks; run it inside Docker-in-Docker on a
machine whose own networks must stay untouched. It needs the test client image
too: `docker build -t openvpn-relay-client:relay-test tests/relay-client`.
`relay-speed/run.sh` starts its own Docker-in-Docker container and shapes the
links only there; `RELAY_VARIANTS="old:<checkout> new:<checkout>"` compares
two relay builds run by run.

`tests/parity/run.sh` sends one list of destinations (`tests/parity/cases.json`:
names and addresses, TCP ports, UDP, IPv6, the FakeIP range, the LAN, the server
itself, an idle flow, 20 MB each way, 150 flows at once) through a real OpenVPN
client, the relay over HTTP/2 and the relay over HTTP/3, as a full-access client
and as a guest, inside its own Docker-in-Docker container. It prints the table
and fails when the relay and OpenVPN differ for a role (the intended differences
are listed, with reasons, in `tests/parity/report.py`), when the relay takes more
than a second to refuse, or when a guest reaches anything local. `PARITY_KEEP=1`
keeps the container, so the next run skips the image builds.

GitHub Actions runs both on every push (`.github/workflows/ci.yml`). A weekly
job (`upstream.yml`) compares the OpenVPN, easy-rsa and Alpine versions
pinned in the Dockerfiles with the newest releases and opens an issue when
one is behind.
