<!-- Network addresses in examples are synthetic; deployment-specific notes are omitted. -->
# Changelog

## 5.12.0 - 2026-12-23

Nothing changes in `.env` or the database. The web image is rebuilt, and only the web
UI and the relay policy restart. Xray restarts once when the new routing rules arrive.

* **The client's access counts in Xray too.** With *Full* (client page → Access) the LAN
  opens through Happ, INCY and v2RayTun, by address and by the names of your own DNS
  server. A *Guest* gets the internet only. **Clients who have full access now get the LAN
  over Xray with this update.** The apps keep private addresses outside the VPN by
  default, so each person changes one setting in the app: the bot shows it, and the guide
  has the details. Nobody reaches this server's own loopback, where its
  database and panels listen.
* **VLESS TLS**, a fourth ready-made protocol: plain HTTPS to your own name, with the
  relay's certificate. It is the first in the apps. On a server that has the other three,
  press **Add VLESS TLS** on the 3x-ui page and forward the port it shows.
* **The bot offers Xray (Happ) first** on Android, Windows and Linux. iPhone and Mac keep
  Apple Relay first. OpenVPN stays one tap away.
* **Fixed: sites that the router's podkop reroutes did not open over Xray** (since 5.9.0)
  when this server uses the router's DNS. Their FakeIP addresses (`198.18.0.0/15`) were
  blocked as private ones.
* A change of the routing rules no longer restarts Xray when 3x-ui can apply it live.

## 5.11.0 - 2026-12-23

Nothing changes in `.env` or the database. The web image is rebuilt, and only the
web UI and the relay policy restart. OpenVPN, the relay and 3x-ui keep running.

* **Telegram bot: *Ключ Xray* in the main menu.** One tap shows the person's own Xray
  link, with the app, a copy button and a QR code. Before, it took about seven taps
  and a one-time page. The link is now in the chat, in a message that cannot be
  forwarded; each device that adds it still takes a place.
* **A device is set up on one screen**: the app, the link, the check and the other ways
  to connect. The steps 1-3 and *Другие способы* are gone.
* **One main menu.** *Мои устройства* is part of it: a button per device. The *OpenVPN*
  button gives the profile at once.
* The check answers over the same screen, so the link stays in sight.
* A one-time link that nobody has used is shown again instead of a new one.
* **A new Telegram username closes the client's Xray link**, because the old account has
  it in its chat. Devices already added keep working; a new device needs the new link.
* A relay profile that was downloaded but not installed can be removed and reissued. The
  bot said *Уже удалено* and gave no new link, and the client page said *No such device*.
* Titles are bold, and a tap on a link copies it. Buttons of older menus keep working.
* The screens of bot admins and of the owner did not change.
* **Docs**: a short README; the manual is now `docs/guide.md`.

## 5.10.0 - 2026-12-23

Nothing changes in `.env` or the database. The web image is rebuilt, and the web
UI and 3x-ui restart once. OpenVPN and the relay keep running.

* **Signed in here, signed in to 3x-ui.** The button **Open the 3x-ui panel ↗** opens the
  panel without its login page. Signing out of this UI ends both. Changing the password of
  this UI ends all open panel sessions: the panel gets a new random password then.
  The panel still answers only the trusted networks.
* **The panel gets a new password, once**, at the first start of this version: the
  old one was never stored. `sudo docker compose logs xui` shows it. The user name
  stays. A panel with two-factor login is left alone and keeps asking.
* **Ready-made protocols.** Turning on *Offer Xray to clients* with an empty 3x-ui
  adds VLESS REALITY, VLESS XHTTP and Hysteria2 with random keys, each on a free
  port. Protocols you have stay as they are. XHTTP starts at port 8448: the 8447 of
  5.9.0 belongs to `relay-policy`.
* **Protocols are configured in 3x-ui only.** The 3x-ui page keeps the switch, a
  list of the protocols with the ports to forward, and the log. **Clients get every
  protocol that is on in 3x-ui**, so switch off there what you do not want to
  give. Until now the page had a toggle for each.

## 5.9.0 - 2026-12-22

Nothing changes in `.env`. The database gets two new tables and two columns by
itself. All images are rebuilt or replaced, so every service restarts once, and
open connections end.

**Security**

* **Xray clients could open local websites by name.** The rule that keeps Xray
  clients, guests too, off the LAN looked at addresses only. A name that resolves
  to an address of this host's networks got through, when that address is not in
  a private range (3x-ui blocks those itself). The networks are now blocked
  after the name is looked up as well. The UI adds this at its start, no action is
  needed. It holds for all inbounds of 3x-ui, also those made in the panel by hand.
* **The block covers IPv6 too.** Until now the UI listed only the IPv4 networks of
  this host, so a LAN with public IPv6 addresses was open to Xray clients.
* The web service writes no access log any more: one-time links and Xray links
  stood in it in full.

**Xray: one link per client**

* Every client has one link for Happ, INCY and v2RayTun in place of a key per
  device. The app shows all protocols you chose, and loads changes every 6 hours.
  The bot, the one-time links and the emails give this link now.
* Each device that adds the link gets keys of its own and takes one of the
  client's configs. The client page and the bot list the devices with their name,
  and when they were last seen. Removing a device ends its keys and changes the
  link, so a lost phone cannot come back. The other devices keep working.
* An app that sends no device ID gets a message in place of servers. The client
  page still makes a **single key** for such an app. Keys issued before keep
  working, and count as before.
* **Several protocols**: the 3x-ui page lists them with a toggle each, and adds
  VLESS REALITY, VLESS XHTTP and Hysteria2 without the panel. Forward the port of
  each one on the router. Hysteria2 uses the relay's certificate (new volume
  `xui-tls`).
* The link is at `/s/<token>`, which answers from anywhere, like `/p/`. A reverse
  proxy that forwards only `/p/` and `/acme/` has to forward `/s/` too.

**Web UI**

* The copy buttons say why they cannot copy when the page is open over plain HTTP.
* The Relay page fits a phone's screen. **Profile signing** folds its settings
  while signing works.

**Packages**

* Alpine 3.25.1, 3x-ui 3.12.0 (Xray 26.11.9), lego 5.10.3, FastAPI 0.168.3,
  uvicorn 0.58.0, psycopg 3.3.10. PostgreSQL stays at 18.7. The relay's
  certificate keeps its key and key type (EC256).
* age 1.4 (backup encryption) makes post-quantum keys, which are about 1960
  characters long. `OVPN_BACKUP_RECIPIENT` takes them now. Keys made before keep
  working. An archive for a new key needs age 1.3 or later to open.
* 3x-ui 3.12 logs everyone out of its panel once. Its Xray no longer starts with
  an unencrypted VLESS or Trojan *outbound* to 100.64.0.0/10 or 198.18.0.0/15: if
  you added one in the panel, change it before the update.
* **Relay**: Go 1.27.5, quic-go 0.67.0, masque-go 0.7.0, golang.org/x/net 0.65.0.
  The relay behaves as before. It is built with the tag `http2legacy`: on Go 1.27
  the HTTP/2 library otherwise no longer tells phones that the relay is
  stopping. To build or test the relay by hand, add `-tags http2legacy`.

## 5.8.2 - 2026-12-22

Nothing changes in `.env` or the database. The relay, web and signer images are
rebuilt. The relay restarts once, and open relay connections end. OpenVPN does
not restart. Installed profiles keep working as they are.

* **Phones look up names through the relay** works on an iPhone now. Until 5.8.1
  the switch put DNS settings into new profiles, and with them an iPhone did not
  connect to the relay at all. iOS most likely asks such a DNS address on port 443
  only, and the relay listens on 8443. New profiles carry two settings of the relay
  itself instead: the phone gives its apps made-up addresses and sends the relay
  the names, and the relay's DNS servers look them up. Tested on one iPhone, on
  Wi-Fi and on mobile data. Not tested on a Mac. Apple does not list the two
  settings in its profile reference.
* **To use it**: turn the switch on, then make a new profile for each phone. Remove
  the old device and delete the old profile on the phone first. A phone that has
  a profile with the old DNS settings needs a new profile too.
* **Made-up addresses at the relay**: some apps send the relay the made-up address
  instead of the name. The relay now connects to the server name in the app's TLS
  hello, on any port. Without a name it closes the connection, and it refuses UDP
  at once, so the app goes to TCP. An app that uses no TLS (some SSH apps) then
  needs an IP address in place of a name.
* The relay settings no longer refuse DNS servers that answer the relay's own name
  with a local address: the phone does not ask them for it. The signer signs no
  DNS settings any more. The **Phone DNS** counter is gone from the Relay page
  (`/metrics` still has it).
* The on/off checkboxes of the web UI are toggles now. The boxes that mark clients
  in the client list stay checkboxes.

## 5.8.1 - 2026-12-22

Fixes from a check of the relay against Apple's documentation and the RFCs.
Nothing changes in `.env` or the database. The relay and web images are
rebuilt: the relay, the web UI and relay-policy restart once, and open relay
connections end. OpenVPN does not restart. Run `docker compose restart
relay-cert` once: it reads its script at the start.

**New profiles**

* **Local websites did not open over the relay** with **Phones look up names
  through the relay** on, when the relay's address is the bare domain
  (`example.com`). New profiles took the relay's own name off the relay with
  `ExcludedDomains`, which also covers every subdomain. So the phone went to
  `nas.example.com` directly, outside the relay. Profiles now use
  `ExcludedFQDNs`, which covers the exact name only. **Install a new relay
  profile** on each phone that got one with the switch on: an installed profile
  does not change by itself.
* **Order for a new profile**: with one device per profile, remove the old
  device on the client's page. Then delete the old relay profile on the phone
  (Settings > General > VPN & Device Management). Only then open the link to the
  new profile. iOS refuses a new profile over one that an earlier certificate
  signed. While a profile whose device was removed is on the phone, the phone
  cannot get its new certificate. The one-time page and the bot now say this.
* `ExcludedFQDNs` needs iOS 18.4 or macOS 15.4. An earlier one may ignore it and
  send its DNS queries through the relay to the relay's own public address. If this
  server cannot reach that address, names do not resolve on such a device: turn
  the switch off before you make its profile.
* **Mac**: a profile with the phone DNS is now for the whole Mac
  (`PayloadScope`). macOS allows DNS settings in no other profile, and people
  report that macOS 26 refuses to install one without this key.

**Relay**

* **DNS over the relay and on the phone now agree.** With DNS servers set, the
  relay's own lookups go to them only. Before, this server's `/etc/hosts` came
  first, and its search domains were tried for names that do not exist. If you
  keep local names in `/etc/hosts`, add them to your DNS server. A name without
  a dot works as before. IPv4 addresses are tried before IPv6 ones.
* A lost DNS packet is sent again after 1 second. A DNS server that never
  answers IPv6 questions no longer makes a name fail. The phone's DNS goes to
  the next server when one answers with a failure. One short silence no longer
  moves every client to the second DNS server.
* **UDP** (calls, QUIC): a "packet too large" message from the network no longer
  ends the connection. Packets to a destination are never split: one that
  is too large for the path is dropped, as the standard asks.
* **Slow mobile links**: the relay waits 1 second, not 300 ms, for the server
  name of a connection to an IPv4 address on 443, so it still follows the
  router's rules.
* **One client cannot take every slot** with unfinished DNS queries: they count
  towards the client's limit and end after 3 seconds.
* TCP to an IPv6 address that the relay cannot use is refused at once, except
  on ports where TLS comes first. The app then takes IPv4.
* An upload that the client breaks off ends with a reset at the destination, not
  with a normal end. What a client sent before it closed is still passed on, for
  up to 2 seconds.
* HTTP/3 clients get the same 2 seconds as HTTP/2 clients when the relay stops,
  the right code after a normal end, and datagrams sent as capsules.
* A relay URL with capitals or `:443` no longer breaks UDP.
* A client that leaves early is no longer counted as a failure of the relay.
* The relay's certificate keeps its private key when it is renewed, so phones
  learn at once that their old HTTP/3 connection is gone.
* A certificate renewal that fails halfway no longer locks out the client's
  relay profile.

Not tested on a phone or a Mac yet.

## 5.8.0 - 2026-12-20

Nothing changes in `.env` or the database tables. Only the web image is
rebuilt: OpenVPN and the relay do not restart, installed profiles do not change.

* **A revoked client frees its Telegram account.** Before, the username and
  the linked account stayed on the revoked client, so a new client could not
  have them ("already set for ..."). Clients revoked earlier, or with
  `revoke.sh`, free theirs when the UI starts. The event log keeps the old
  username (`telegram_released`). Unused bot invitations of a revoked client
  stop working. A suspended or expired client keeps its account.
* **Delete a client in one step**: *Delete...* in the menu of each client, for
  several selected clients, and on the client page. A client with a valid
  certificate is revoked first. Before, only a revoked client could be deleted,
  from the closed "Danger zone".
* **Contact** in the client list (a column, or under the name in a narrow window):
  the Telegram username, green when the
  client has opened the bot and orange when not yet, and the address links were
  last emailed to. The client page shows the same. The search finds both, and
  *+ Filter* has "Telegram not linked".
* **No admin message on a first contact**: the bot no longer writes to the
  admin when a client opens it for the first time. Requests for access from
  people the bot does not know still arrive.

## 5.7.0 - 2026-12-15

Nothing changes in the database. The relay and web images are rebuilt, so the
relay restarts once. Installed profiles do not change. `APPLE_RELAY_DEBUG` is
no longer read: remove it from `.env`.

* **Complete relay log from the UI**: a "complete log" switch in the Logs card
  of the Relay page. It takes effect at once, with no restart, and the UI
  applies it again when the relay restarts. With it on, the relay logs every
  line (no cap per second), a progress line per HTTP/3 connection every
  10 s and every DNS-over-HTTPS query of the phones. Refused and failed
  queries now get a line too: before, they only counted.
* **Requests other than CONNECT** (a `GET` to the relay, for example): their
  refusal line has `path`, the first 16 characters of the path. Before, the
  path was logged only with `APPLE_RELAY_DEBUG`.
* **A failed HTTP/2 handshake** has `error`: what TLS said, for example
  `remote error: tls: bad certificate`. Before, it was only `"close":"error"`.

## 5.6.1 - 2026-12-15

Nothing changes in `.env` or the database. The OpenVPN, relay, web and
relay-policy images are rebuilt, so OpenVPN and the relay restart once.
Installed profiles do not change.

* **OpenVPN 2.7.10**: it fixes a crash on malformed UDP packets and a crash
  of the management `status` command during a reconnect with kernel offload
  (DCO). The UI sends that command when the status file is missing or stale.
* **The relay asks the next DNS server** of its list when one gives no answer
  within 2 seconds, or answers with an error, as an OpenVPN phone does.
  Before, it asked only the first one, and with that server down every new
  connection by name waited 5 seconds and failed. A server that gave no
  answer to 3 lookups in a row is asked last for 30 seconds. This
  applies to the relay's own lookups, to DNS over HTTPS and to DNS to port 53.
* **Security**: on DNS over HTTPS, a `%00` in the path could make the relay
  take a device-bound profile without its certificate, because the
  certificate's fingerprint is not secret. The relay now refuses such a path.
  This affected DNS lookups only. Connections (CONNECT) were never affected.
* After a database error while no VPN client was connected, the OpenVPN
  collector failed on every turn until a client connected. Sessions left open
  are now closed on the next turn.
* A NUL byte in a log line (a crash can leave them in `openvpn.log`) stopped
  the stored logs and the reading of rejections and session details. NUL
  bytes are now dropped.
* Relay refusals were counted again after each restart of the web service.
  The last counted refusal is now kept in the database.
* **Faster log cards**: a log card without a search reads each log with its
  own index. With 3 million stored lines, its refresh every 10 seconds took
  170 to 340 ms and now takes under 1 ms.
* `POST /api/relay/authorize` on the web UI's port is gone. The relay has
  asked the relay-policy service (port 8447) since 2.0.0, and the route
  told anyone who reached the UI which client names have a shared relay
  profile. If `APPLE_RELAY_AUTH_URL` in `.env` points at the UI's port,
  remove that line.
* The **Throughput now** tile on the Overview gives its peak in bit/s. It
  showed bytes "per step".
* Unused code is removed: four JavaScript helpers, seven CSS rules and one
  database property.
* `scripts/upgrade.sh`: when the new web container does not become healthy,
  the relay and its policy service are started anyway. Before, the script
  stopped and left them stopped.

## 5.6.0 - 2026-12-15

The database gets a new table (`service_logs`). Nothing changes in `.env`.
The relay, web and relay-policy images are rebuilt, so the relay restarts
once. Installed profiles do not change.

* **Logs by date**: the OpenVPN, Relay and 3x-ui pages show stored log lines.
  The web service reads new lines every few seconds (openvpn.log, the 2FA
  log, the relay's log, the 3x-ui panel log) and keeps them 14 days. Each log
  card has **From** and **to**, a search and **Download** (a text file, 20000
  lines at most). The history starts with the upgrade. Backups do not
  include the lines. The management lines of the UI's own polling are not
  stored, so the "hide polling" switch is gone.
* The relay numbers the lines of its log, and `/log?after=<number>` on its
  loopback status port answers with the newer ones as JSON. The web service
  reads them once each, also across restarts of either. `/api/relay/log` and
  `/api/xray/log` are gone (`/api/logs` and `/api/logs.txt` replace them).
* **Relay settings like OpenVPN's**: **Relay → Settings** has three sections.
  *Profile address*: the relay address in profiles (empty: the domain) and
  its public port, in place of the relay URL. *Relay network*: the relay's
  own DNS servers and the networks guests cannot reach, and the phone DNS
  switch. Until you change them, the lists are OpenVPN's (its DNS servers
  and pushed routes), as in 5.5.0. *Profiles*: offer profiles, one device per
  profile, configs per client, remove unused devices.
* The Relay page: shorter texts with one hint per field in place of the
  "How ... works" folds. **Profile signing** has its fields side by side
  and **Block unsigned downloads** in place of "Require signed relay
  profiles" (the same setting). The open connections and the recent events
  are one **Activity** card with two tabs, no longer folded away.

## 5.5.0 - 2026-12-15

Nothing changes in `.env` or the database. The relay, web and relay-policy
images are rebuilt, so the relay restarts once. Installed profiles do not
change.

* **The relay uses the DNS servers of OpenVPN**: the policy service gives the
  relay OpenVPN's DNS servers (**OpenVPN → VPN network**, saved, or what
  `server.conf` pushes). The relay asks the first one for its own lookups,
  for DNS to port 53 and for the phone's DNS over HTTPS, as an OpenVPN phone
  does. Without any, it asks this server's resolver, as before.
* **Phones look up names through the relay**: a switch in **Relay →
  Settings** in place of `APPLE_RELAY_DNS`. New profiles then carry DNS
  settings, and the phone no longer uses the DNS of the Wi-Fi or mobile
  network it is on. Until the relay settings are saved once,
  `APPLE_RELAY_DNS=1` turns it on. Download a new profile to get the DNS
  settings. On iOS before 26 names do not resolve while the relay is
  unreachable (no fallback).

## 5.4.0 - 2026-12-15

Nothing changes in `.env`, the database or the profiles. The relay, web and
relay-policy images are rebuilt, so the relay restarts once.

* **Why the relay refused a profile**: the policy service now tells the relay
  the reason of each refusal: unknown profile, wrong profile secret, profile
  older than the certificate, certificate expired or revoked, suspended,
  relay profiles off, unknown device, device removed, no device certificate
  or other device certificate. It names the client only when this server
  knows the credential. Before, the relay logged only `authorization_denied`
  with no client.
* The reason shows on the Relay page (Recent activity) and in the relay's
  log line (`deny_reason`, `deny_client`). A refused profile does not count
  as a relay session of its client.
* **Rejected connections** now list relay refusals next to OpenVPN ones, as
  `relay: <reason>`, on the Overview and on the client's page. Requests
  without any credential (scanners) are not listed.

## 5.3.0 - 2026-12-15

Nothing changes in `.env`, the database or the profiles. The relay and web
images are rebuilt, so the relay restarts once.

* **One page per service**: the sidebar has **OpenVPN**, **Relay** and
  **3x-ui**. Each page holds the settings and the log of its service.
  * **OpenVPN** is the old Server page. It now also has the address and
    ports in profiles and the VPN network (subnets, pool, DNS, routes).
  * **Relay** now also has the relay URL, the relay profile switches,
    configs per client and the days before unused devices go.
  * **3x-ui** is a new page with the Xray settings and the link to the panel.
* **Settings** keeps the domain and website hostname, the reverse proxy,
  Telegram, email, the router and the account. Old links (`#/server`,
  `#/settings/vpn`, `#/settings/relay`, `#/settings/xray`) open the new
  places. Needs attention buttons go to the page of the service.
* **Relay log**: the relay keeps its last 1000 log lines in memory and serves
  them on its loopback port (`/log`). The Relay page shows them.
* **3x-ui log**: the 3x-ui page shows the panel log, with Xray's start-up
  lines, warnings and errors. The Xray access log stays off.
* The relay settings no longer repeat the listener and certificate state;
  the tiles at the top of the Relay page show it.
* Fix: the settings bar showed "null" under *All changes saved*.

## 5.2.0 - 2026-12-13

Nothing changes in `.env` or the profiles. The database gets new columns at
the first start: speed columns in `traffic_hour` and `traffic_day`, and the
last 3x-ui counters in `xray_keys`. Older backups still restore.

* **Xray traffic is counted**: the UI reads each key's traffic counters from
  3x-ui every 20 seconds and stores the growth per minute as a third source,
  `xray`. Totals, charts, the source switch, Top clients, the client pages and
  the CSV export show OpenVPN, relay and Xray. The first look at a key only
  sets its starting point, so earlier traffic is not counted.
* **Download speed while in use**: a new Overview card shows the mean
  download speed of OpenVPN, the relay and Xray over the last 14 days. It
  also shows the fastest minute and a table per client. Only minutes with at
  least 1 MB downloaded over one channel count, so idle connections do not
  lower the mean. These minutes are kept when minutes fold into hours and
  days. CSV gives one row per day, client and channel. The card shows what
  clients downloaded, not what the line can carry.
* **Fewer bot messages to admins**: no message when a key is first used or a
  client adds a device. When a service is back after an outage, the bot edits
  the outage message instead of sending a new one.
* **Bot fixes**: the «Получить профиль» button opened nothing; it now opens
  the OpenVPN setup. Shorter texts on the suspended screen and the Xray link.

## 5.1.0 - 2026-12-06

This release changes the web UI and the bot texts only. Nothing changes in
`.env`, the database or the profiles.

* **Overview with traffic**: the Statistics page is now part of the Overview.
  Needs attention, Services and Connected now come first. The traffic charts
  follow, with their own period and CSV export. Old `#/statistics` links open
  the Overview. The rejections item in Needs attention has no button now,
  because the list is at the bottom of the same page.
* **Colours**: the dark theme is dark blue, not black. Text and shadows are
  dark blue in the light theme too. Working states are green (online, live,
  Running, Open, signed downloads). Warnings are orange.
* **One value per cell**: the Access column shows `Full` or `Guest`. The relay
  listeners show `Open` or `Closed`. Status rows show one coloured word and
  the details next to it.
* **Shorter texts**: labels, hints, confirmations, messages and the bot
  screens use short plain sentences. The bot shows access as «полный» or
  «гостевой».
* **Relay page**: state first, then Profile signing, then Diagnostics in a
  fold. The signer URL field no longer fills in the old gateway path.
* **Docs**: the README and the 5.0.0 entry use short plain sentences.

## 5.0.0 - 2026-12-06

This release removes the compatibility code for older releases. Installed
OpenVPN profiles and Apple relay profiles keep working. All other code that
only carried older releases forward is removed. Update from 4.1 only. A 3.x
server must go to v4.1.0 first (README, Upgrading to 5.0).

* **Relay straight to this server**: the relay serves HTTP/2 only over its own
  TLS on TCP 8443 (`APPLE_RELAY_HTTP2_TLS_BIND`, now `:8443` by default), next
  to HTTP/3 on UDP 8443. The plaintext backend for a gateway on port 8444,
  `APPLE_RELAY_HTTP2_BIND`, `APPLE_RELAY_TRUSTED_PROXIES` and the relay's
  proxy settings file are gone. The relay status reports only `http2` and
  `http3`. Forward TCP and UDP 8443 to this server.
  `APPLE_RELAY_HTTP2_TLS_BIND=off` now means HTTP/3 only.
* **Profile signing by default**: the `profile-signer` service always runs. It
  signs with the certificate that relay-cert puts in `data/relay-tls/` (no
  `acme.json`). The UI calls it at `http://127.0.0.1:8085/internal/relay-sign`
  unless told otherwise. `scripts/setup-env.py` generates
  `RELAY_PROFILE_SIGNING_TOKEN`. A signer URL saved in Relay → Profile signing
  still wins. To drop it, choose **Use environment**. Unsigned downloads need
  `OVPN_RELAY_REQUIRE_SIGNED=false` and an empty signer URL saved there.
* **No gateway file**: `network.private.json`, `GET /api/network/traefik.json`,
  `scripts/export-relay-cert.py`, the gateway's web and relay backends and its
  additional websites are removed. Settings → **Reverse proxy** keeps the
  proxy's addresses and the trusted networks.
* **Older releases**: these parts are removed:
  * The SQLite import. `migrate_db` now does only `restore` and `dump`.
  * The database upgrades that ran at start. The schema is created as it is.
  * The move into `data/` (`scripts/move-to-data.py`).
  * `scripts/recover-checkout.py`.
  * The old `config/network` and container-name fallbacks.
  * The columns of the client web accounts.
  * The 24h/7d/30d/90d ranges. `today`, `yesterday`, `week`, `month`,
    `last_month`, `all` and `custom` stay.
  * The `http3` key of the relay settings.

  A backup made before 5.0 restores on v4.1.0.
* **Telegram bot**: only `/start`, `/menu`, `/connect`, `/devices`, `/help`,
  `/users` and the current buttons remain. The commands and keyboard labels of
  2.7 to 2.14 are gone.
* Kept on purpose: `tls-auth` profiles, the shared relay credential of
  profiles from before one-device profiles, `APPLE_RELAY_TRANSPORT=both`, Xray
  keys made before 2.11, and the `X-OpenVPN-Portal-Only` header.
* The upgrade test starts from v4.1.0. `tests/relay-stack.py` and CI run
  without Traefik.

## 4.1.0 - 2026-12-06

The admin UI is redesigned: what needs attention first, charts on their own
page, and a client page built around tabs and a side rail. Same endpoints, same
confirmations; still no JavaScript dependencies, light and dark theme. The
palette is near-monochrome with one blue accent, green for "up" and one red.

* **Overview** (was Dashboard): **Needs attention** lists errors first, then
  warnings, each with one action (unreachable management interface, profile
  host, TLS key, CRL, static IPs, 2FA secrets, the traffic collector, a service
  down; expiring client, CRL, server and CA certificates, no recent backup, many
  rejected attempts); a **Services**
  panel (OpenVPN, Apple relay, relay policy, PostgreSQL, Xray, Telegram bot with
  the time of its last poll); **Connected now** with a disconnect button. The
  sidebar shows the count of errors and warnings on every page (asked every
  minute). New `GET /api/attention`; `/api/overview` adds `attention` and keeps
  `warnings`.
* **Statistics** (new page): the period's traffic by source with a CSV export,
  busiest hours (weekday × hour, last 7 days), top clients, throughput in the
  last hour, active clients per day (14 days), traffic by channel, podkop
  sections and rejected attempts. New `GET /api/statistics?tz=`. Xray traffic
  is not recorded, so it is not in these numbers.
* **Clients**: channel chips, a certificate bar, access and traffic columns;
  filters (online, needs renewal, never connected, guests, suspended, and more
  under **+ Filter**) as `?filter=` links; **saved views** in the sidebar
  (stored in the browser); bulk **Renew** (with a confirmation), make guest,
  full access, suspend and revoke; **Send profile** menu per row.
* **Client page**: tabs Overview, Traffic, Sessions, Relay flows and History as
  links (`#/clients/<name>/<tab>`); the Overview lists the OpenVPN profile,
  relay devices and Xray keys in one place with the recent activity and the
  note; a rail with **Send a profile**, **Access** (full or guest, static IP,
  2FA, config limit), **Certificate** and a folded **Danger zone**.
  `/api/events` takes `name=` for one client's history.
* **New client**: name, note, access, the profiles to send and **Advanced**
  (validity, passphrase, 2FA, static IP, config limit) on the left; on the
  right how to deliver them (Telegram bot, one-time link, email, download) and
  a one-line summary; **Create and send**. The form is checked before the client
  is created; a delivery that fails afterwards is reported and opens the
  client's page.
* **Tests**: the upgrade test also makes Apple relay profiles on the old
  server (full, guest, suspended) and checks that the relay policy gives each
  the same answer after the upgrade.

## 4.0.0 - 2026-12-06

The repository is restructured as one access service. Behaviour, the API, the
web pages, `.env` and installed profiles are unchanged; the layout of the
checkout and the names of the images and the web service change. See README,
*Upgrading to 4.0*.

* **The server's state moves into `data/`** (PKI, profiles, `server.conf`,
  `config/`, 3x-ui, the relay certificate, logs, backups), mounted at
  `/etc/openvpn` as before. Compose refuses to start without `data/` instead
  of creating empty folders. `scripts/move-to-data.py` moves a 3.x server's
  state (stack stopped, before `git pull`; never overwrites, can be re-run),
  points `APPLE_RELAY_TLS_DIR` to `./data/relay-tls` and keeps the Compose
  project of the database volume (`COMPOSE_PROJECT_NAME`).
* **Code moves into `services/`** (`openvpn`, `web`, `relay`, `signer`,
  `relay-cert`, `xui`, `postgres`) and **host scripts into `scripts/`**
  (`setup-env.py`, `move-to-data.py`, `backup.sh`, `upgrade.sh` (was
  `bin/upgrade-relay.sh`), `recover-checkout.py`, `relay-capture.sh`,
  `export-relay-cert.py`). Defaults for `data/` (`server.conf`,
  `client.conf`, `fw-rules.sh`, `easy-rsa.vars`) are in
  `services/openvpn/defaults/`; the OpenVPN container adds a missing
  `fw-rules.sh` and `easy-rsa.vars` on start.
* **Names**: the web service is `web` (container `access-web`, was
  `openvpn-ui`), the 3x-ui container `access-xui`; images `access-openvpn`,
  `access-web`, `access-relay`, `access-signer`. The Compose project name is
  pinned to `openvpn-server`. Runtime identifiers stay: the session cookie,
  `OVPN_*` variables, PostgreSQL roles, the 3x-ui client comment and rule tag,
  `openvpn-ui.json`, `openvpn-ui.pgdump`, `/p/` and `/acme/`.
* **Code**: the UI's `main.py` is split into `app/api/*` routers and shared
  modules (`core`, `bot_service`, `share_links`, `clients_view`, ...); the
  Telegram bot is a package of screens; the API tests are a package of files.
* **Backups**: `scripts/backup.sh` restores old flat archives and directories
  into `data/`; the UI's archives keep `docker-compose.yml` and `.env` (read
  from `/opt/host`).
* **Tests**: `tests/e2e/upgrade.sh` upgrades a real 3.0.0 server through the
  README steps and checks the CA, clients, history, an edited `fw-rules.sh`,
  the Compose project and a 3.0.0 profile (CI job `upgrade`).

## 3.0.0 - 2026-12-06

Clients no longer have a website. They get and manage their access in the
Telegram bot, or receive one-time links by email from an administrator. The
web UI is for administrators only, and no Traefik gateway is needed any more.

* **The personal portal is removed**: `/portal`, `/api/portal/*`, client
  sign-in, portal passwords (the bot's *Пароль от сайта* and `/password`), the
  guest portal listener, guest links and **Check guest access**. Client web
  accounts are deleted on the first start. The sign-in form is for
  administrators only.
* **One public hostname** (e.g. `access.<domain>`) for the website and the
  links: through the reverse proxy, only the one-time links (`/p/`) and device
  enrolment (`/acme/`) answer everyone; the admin pages, their API and the
  3x-ui panel answer only the **trusted networks** of Settings → Network (the
  client from `X-Forwarded-For` of a gateway address). Everything else,
  sign-in included, is 404, even with an administrator cookie; a request with
  forwarding headers from an address that is not a gateway address, or with
  no trusted networks set, gets only the links. A separate link hostname can
  instead get `X-OpenVPN-Portal-Only: 1` from the proxy (links only, for
  everyone).
* **The 3x-ui panel through the UI** at `https://<website hostname>/<panel
  path>/`, WebSockets included (new dependency: `wsproto`); the UI's session
  cookie is not passed on. `XUI_LISTEN` now defaults to `127.0.0.1`.
* **Guests**: internet only, over OpenVPN and the Apple relay. The firewall no
  longer redirects guests' HTTPS to a portal listener, and the relay no longer
  carries guest connections to it.
* **Keys by email**: Settings → Email (SMTP), *Send by email*
  on the client page and *Отправить ссылки на почту* on the bot's user card:
  one-time links for the chosen profiles plus a bot invitation.
* **First use of a key**: the first connection of each OpenVPN certificate,
  relay credential and Xray key is written to the event log
  (`key_first_used`) and sent to the owner's chat and the admin who added the
  client. Keys used before the upgrade are recorded without messages.
* **Profile signer on this server**: the `profile-signer` service (compose
  profile `profile-signing`) signs relay profiles with the relay's own
  certificate from `relay-cert`, on `127.0.0.1:8085`; the UI accepts an
  `http://` signer URL on loopback only.
* **Relay ports** on the Relay page and in Settings → Apple relay (UDP/TCP of
  each listener, and the ports to forward on the router).
* The gateway file still has `portal_listener` and `guest_links`, now always
  empty, so an older gateway imports it.

## 2.17.0 - 2026-12-05

* **Telegram bot: the owner's chat.** The main menu shows the server (OpenVPN,
  Apple Relay, Xray working or not), what is connected now, users and bot
  admins. *Сервер* adds traffic today and the version, and restarts OpenVPN
  or Xray after a confirmation that works once, for two minutes.
* **Alerts** to the owner's chat when a part has not worked for a minute, and
  when it works again; *Тихо 1 ч* silences them. Unknown (no answer yet) is
  not down.
* **Bot admins from the bot**: add (`@username` or ID), remove, and a limit
  of users each may add (new column `telegram_admins.max_clients`, also
  `PUT /api/telegram/admins/{id}`); the limit applies to the bot's wizard and
  to `/add`. The owner sees each admin's users.
* **Search** in the users list (client name or Telegram username), for the
  owner and bot admins.
* **Broadcast** from the owner's chat to all users, users with Xray keys,
  users with Apple relay devices, or one admin's users, after a preview; one
  at a time, throttled, with a delivery report.

## 2.16.0 - 2026-12-05

* **Suspend a client** (client page, and bot admins in the bot): every way in
  shuts - OpenVPN sessions are killed and refused (`suspended` among the
  rejected attempts), relay devices are refused (open connections within the
  relay's 5 s recheck), the client's Xray keys are switched off in 3x-ui, open
  one-time links are dropped and new ones refused. Nothing is removed; *Resume* turns it all back on. The marker is a
  file in the new `suspended/` folder, which backups now include.
* **Telegram bot: bot admins.** The main menu counts the admin's users and
  those online, *+ Пользователь* takes a client name alone for an
  invite-only user, the list shows two users per row with their state and
  places and a filter, and a user's card lists the devices with *Устройства*
  (delete), *Выдать ключ* (a one-time link to forward), *− место / + место*
  and *Приостановить*.
* **Requests**: a client asks for one more place (when all are taken) or
  writes to the admin from *Помощь*; the admin who added them answers from the
  message or from *Запросы* (new table `telegram_requests`). That admin also
  hears of a new device of their users.
* Upgrading: `git pull && sudo docker compose up -d --build`. The OpenVPN
  container changes (the suspend check on connect) and the relay-policy
  service gets the `suspended` folder mounted read-only, so clients reconnect
  once.

## 2.15.0 - 2026-12-05

* **Telegram bot: setting up a device.** *+ Устройство* asks what the device is
  (iPhone / iPad, Android, Mac, Windows, Linux / router) and picks the way:
  Apple Relay on Apple devices, OpenVPN elsewhere, the others under *Другие
  способы*. Then the steps: the app (a store or download button), the one-time
  link (open, copy, or a QR code sent as a photo that is deleted after 10
  minutes) and a check of the devices online now. A person linked a moment ago
  starts there. The relay profile or Xray key takes the device's name.
* **Main menu and *Мои устройства*: a line per device** (● online now, ○ not,
  name, last seen). A device's card renames it, reissues it (the old profile or
  key stops, a link to a new one follows) or deletes it. With all places taken
  the bot offers to delete the device unused the longest. *Помощь* gives short
  fixes per problem. Buttons of 2.14 still work.
* Relay devices, Xray keys and one-time links have a name (`label`, new
  column); the live relay status lists the credentials online.

## 2.14.0 - 2026-12-04

* **Clients page: devices.** A new *Devices* column (and line on phones): the
  devices connected now by kind - OpenVPN connections, Apple relay devices with
  an open connection (an unbound profile counts once), Xray keys with recent
  traffic - and under them the configs the client holds ("1 relay · 1 Xray ·
  2 of 3"). Xray comes from 3x-ui's list of online keys, read every 20 s; when
  3x-ui does not answer it shows no number rather than 0. A client online only
  over Xray is online, and there is an *On Xray* filter. The client page's
  *Online now* tile gives the same count.
* **Telegram bot: one menu message.** Buttons under the bot's message change it
  in place, with *Назад* and *Главное меню*; a typed command sends the menu anew
  and deletes the old one (older than Telegram's 48 hours: its buttons go) and
  the typed message. The first menu takes away the keyboard of 2.7-2.13, whose
  labels and commands still work. Links and passwords are shown in the menu
  (protected) and leave with *Назад*; a password is taken off the screen after
  10 minutes. Main menu: access, end date, devices now and the configs number;
  *Подключить устройство*, *Мои устройства* (OpenVPN devices now, relay devices
  and Xray keys with *Удалить*), *Пароль от сайта*, *Помощь*. Texts tell people
  to free a place themselves; the one-time page says the same.
* **Bot admins** (Settings → Telegram → Bot admins, by @username or ID): in the
  bot they add users with rights (full or guest, 30/90/365 days, number of
  configs; a one-time start link to forward) and manage the users they added:
  extend (only to a later date), guest or full, configs number, invite link,
  revoke. Your own chat manages every client, and an access request arrives with
  an *Добавить* button. Actions run through the web UI's code; the event log
  names the admin (`telegram:@name`). New table `telegram_admins`, column
  `clients.added_by`; the bot's menu messages are kept in `telegram_screens`.

## 2.13.6 - 2026-11-29

On mobile data a relay phone resolves names with the carrier's DNS before it
relays a connection; a carrier that refuses a name (Instagram) stops that
connection before the relay sees it. On home Wi-Fi and over OpenVPN the phone
asks the home router and everything works.

* **DNS over HTTPS at the relay** (RFC 8484): `GET` and `POST`
  `/dns-query/<credential>` on the relay's own listeners (HTTP/2, HTTP/3,
  through the gateway). The credential is what a profile sends after `Bearer `
  and is checked the same way, the device's certificate included (403 when
  denied). The message goes unchanged to this server's resolver (the first
  `nameserver` in `/etc/resolv.conf`) over UDP, again over TCP when the answer
  is truncated; no answer within 3 s is a 502. The queries are not flows: they
  are not in the Relay page's list or the flow log; `/metrics` counts them
  (`relay_doh_queries_total` with `_seconds_total`, `relay_doh_failures_total`,
  `relay_doh_denied_total`), and with `APPLE_RELAY_DEBUG=1` each one is a
  `relay doh` log line (client, name, type, rcode, ms). The path with the
  credential is never logged by the relay.
* **`APPLE_RELAY_DNS=1`** (off by default): new relay profiles, device-bound
  ones too, carry a DNS settings payload (`com.apple.dnsSettings.managed`)
  that points at that address, with `AllowFailover` (the network's DNS when
  the relay's does not work; Apple lists the key for iOS 26 and later, an
  earlier iOS has no such fallback). Installed profiles are unchanged. Such a
  profile also excludes the relay's own host name from the relay
  (`ExcludedDomains`), so the phone reaches its DNS directly. Not confirmed on
  a phone yet.
* **Profile signer**: accepts that payload as the last one, for the relay's own
  URL with the profile's own credential (and identity) only. Update the signer
  on the gateway before `APPLE_RELAY_DNS=1`; an older signer refuses the
  profiles and downloads fail. On a gateway that builds the signer from a
  pinned revision: `PROFILE_SIGNER_SOURCE=https://github.com/dkagramanyan/openvpn-server.git#v2.13.6`
  in its `.env`, then `sudo docker compose --profile profile-signing up -d --build`.
* The start-up warning about TCP congestion control now also gives the
  `modprobe` command: on a host without the `tcp_bbr` module loaded the
  container cannot switch to BBR, and the relay over HTTP/2 stays on CUBIC.

## 2.13.5 - 2026-11-29

On one phone's mobile data the relay over HTTP/3 left pages empty while HTTP/2
and Wi-Fi worked. This release makes the relay's log show why, and adds the
settings to try against it.

* **Relay log for debugging a bad path.** Every finished flow's line now says
  who ended it (`closed_by`, `close`), when the destination first answered and
  when the last byte passed each way, how much of the destination's data the
  client's stream took (`down_sent` against `bytes_down`, `down_wait_ms`), the
  client's connection and address (`conn`, `remote`), the TLS ClientHello as it
  passed (`tls`: name, ALPN, early data, resumption, ECH) and the destination's
  first answer (`tls_server`), DNS/connect/hello times and UDP datagram counts.
  `bytes_down` counts what was read from the destination.
* **A line per client connection** (`relay conn {...}`): open (ALPN, TLS
  resumption, handshake time), close (reason, flows, bytes, and the path: RTT,
  packets sent and lost, MTU; for HTTP/3 also probe timeouts, losses of large
  packets, address changes), failed handshakes, and `stalled` when an HTTP/3
  connection gets no acknowledgement for 3 s.
* `APPLE_RELAY_DEBUG=1`: no cap on log lines and a progress line per HTTP/3
  connection every 10 s. `bin/relay-capture.sh` writes one file to read or send.
* **HTTP/3 packet size settings**: `APPLE_RELAY_QUIC_INITIAL_PACKET` (start,
  1200-1452) and `APPLE_RELAY_QUIC_MAX_PACKET` (a fixed size, discovery off),
  for paths that drop large packets silently: quic-go only ever grows the
  packet size on one path and never shrinks it. Defaults unchanged (start
  1280, discovery to 1452).
* Tests: `PARITY_MOBILE=1 tests/parity/run.sh` visits a web site over OpenVPN
  and the relay on paths like a phone's (delay and loss, small MTU without
  ICMP, a path that shrinks, NAT rebinding, UDP blocked, lossy or policed).

## 2.13.4 - 2026-11-29

Over OpenVPN a phone asks the LAN router for every name and gets its FakeIP
answers, so every app follows the router's rules. Over the relay apps that
resolve names themselves (Instagram) got real addresses and took another route;
search and profiles did not load.

* **Relay: DNS like on the VPN.** UDP and TCP to port 53 at any address
  (8.8.8.8, an IPv6 server, a name) are answered by this server's resolver,
  for guests too: an app that asks a public DNS server gets the LAN router's
  answers (FakeIP for the names the router proxies). Shown as `dns=local`.
* **Relay: apps that dial addresses themselves follow the router's rules.**
  TCP to an IPv4 address on 443 whose TLS server name resolves into the
  router's range (`APPLE_RELAY_UDP_REFUSED`, 198.18.0.0/15 by default) goes by
  that name (`sni=<name>`); QUIC to such an address is refused once the server
  name in its first packets is read (`udp_unavailable`, `sni=<name>`), so the
  app goes to TCP, as over OpenVPN. Other addresses are carried as before; a
  server that speaks first on 443 waits 300 ms. With
  `APPLE_RELAY_UDP_REFUSED=off` none of this applies.
* `tests/parity`: rows for DNS at any address and for an app that dials the
  real address of a proxied name (QUIC, then TLS); every probe case has a
  deadline.

## 2.13.3 - 2026-11-29

* **Relay: IPv6 addresses the server cannot reach are followed by name.** A TCP
  connection to an IPv6 address the relay cannot use (this server has no IPv6
  route, or the client is a guest) is no longer refused. The relay reads the
  TLS hello and connects to the server name in it, by the same rules as a
  connection to that name; the Relay page shows such a connection with
  `sni=<name>`. Instagram's realtime channel kept retrying such addresses over
  the relay (over OpenVPN the phone has no IPv6 and never tries them), and
  profiles and Reels did not load. Without a server name the connection is
  closed. UDP to such an address is still refused at once.
* Relay: a guest's UDP flow to an IPv6 address, or any flow to a name with only
  IPv6 addresses, is answered "no route" (502) instead of "forbidden" (403), as
  OpenVPN's `block-ipv6` answers it. What a guest may reach is unchanged; on
  the Relay page these attempts count as "failed", not "blocked".
* **`tests/parity`**: one list of destinations through a real OpenVPN client,
  the relay over HTTP/2 and the relay over HTTP/3, for a full-access client and
  a guest, inside one Docker-in-Docker container. It fails when the relay and
  OpenVPN differ for a role (intended differences are listed with reasons),
  when the relay takes more than a second to refuse, or when a guest reaches
  anything local. New CI job `parity`.

## 2.13.2 - 2026-11-29

* **quic-go back to 0.64.1**, the version that ran against real iPhones.
  0.66.0 closes the whole HTTP/3 connection on several protocol slips it used
  to tolerate, and upstream reports data races on a path switch (a phone
  changing networks) fixed only after its release. Not proven to be the cause
  of the Instagram report; everything else of 2.13.1 stays.

## 2.13.1 - 2026-11-29

Relay: open flows ride out short policy outages, cancelled requests are no
longer counted as failures, quic-go 0.66.0, and tests for device-bound
profiles and speed.

* **Open relay flows survive a short policy outage.** A flow is still closed at
  once when its access is revoked or changed; while the policy service is
  unavailable (or the relay is short of check slots) it stays open for up to
  60 seconds instead of being cut at the next 5-second check. New flows still
  fail closed.
* **A request the phone cancels is no longer an "authorization unavailable"
  failure.** The 1 % of 503s in the relay log (0 ms, no client) match phones
  resetting a request while it is checked; they are now logged as
  `client_cancelled` (499) and not counted as failures. If
  `relay_authorization_capacity_errors_total` on `/metrics` is above 0, check
  slots ran out too.
* Authorization checks wait up to a second for a free slot instead of failing
  at once under a burst of credentials.
* Closed-flow log lines are capped at 50 per second (the rest is counted as
  suppressed); the Relay page and saved history keep every flow.
* **quic-go 0.66.0**: DATAGRAM frames no longer starve ACKs, a new connection
  ID after NAT rebinding, no send-queue stall, no abort after a loss burst, no
  duplicate DATAGRAM delivery. The HTTP/3 response header is now sent
  explicitly. Speed at 0 / 0.1 / 1 % loss is within noise of 0.64.1.
* Tests: device-bound profiles with the real policy service over HTTP/2,
  HTTP/3 and the gateway (`tests/relay-stack.py`), revocation at production
  intervals, destinations per role, certificate reload and restart with open
  flows; `tests/relay-speed/run.sh` measures throughput and first-byte time at
  0 / 0.1 / 1 % loss.

## 2.13.0 - 2026-11-29

Telegram bot reworked, `/add` for the admin, access fixes found by a code
audit, and relay profiles of phones no longer used are removed.

* **Bot: no repeats after a restart or an outage.** The bot keeps its place in
  the update queue in the database and drops a backlog older than a minute, so
  presses made while it was down do not hand out links or passwords later. It
  waits as long as Telegram asks after a 429, keeps polling after any error and
  answers through the bot that received the message after a token change; a
  token saved in Settings gets its command menu. Several people are served at
  once (one slow 3x-ui call no longer holds up the rest), each chat in order.
  Unknown accounts get one answer an hour.
* **Bot: «Мои подключения» in one message.** The list, the question (with a red
  *Да, удалить*) and the result replace each other in place, and the buttons go
  at the end. Every press gets a short answer; an old button changes nothing.
* **Bot: safer portal passwords.** A new password counts only once Telegram has
  taken the message, so a failed send leaves the old one working; a second
  press within a minute makes no other. The message cannot be forwarded, has a
  *Скопировать пароль* button and is deleted after 10 minutes (also after a
  restart). One-time links cannot be forwarded either.
* **Bot: installed relay profiles.** After a relay profile bound to one device is
  installed, the bot tells its owner.
* **Bot: `/add <name> <@username>` in the admin chat** makes a client as the
  client list does and answers with a one-time start link (7 days): whoever
  opens it is bound to the client, whatever their username. The username works
  as before.
* **Removed relay devices are found by inactivity.** Settings → Apple relay →
  *Remove devices not seen for N days* (default 30, 0 = never): a device-bound
  profile not used for that long (never used: since its install) is removed
  hourly, as with **Remove**, its place is free and the owner is told in the
  bot. iOS tells the server nothing when a profile is deleted; a phone switched
  off that long can download a new profile. Nothing is removed while the relay
  has reported no connection at all for a day.
* **A revoked client's Xray key no longer survives.** Keys 3x-ui could not
  remove at revocation (Xray off, 3x-ui down) are removed at the next check or
  key, and a client created again under the name never inherits them.
* **Configs per client hold under load.** Two downloads, keys or one-time
  links at once no longer pass the number; a relay profile that cannot be
  signed no longer holds a place for a week.
* **One-time links:** a second fetch while the first one fails now gets the
  file instead of "link used"; a link whose first fetch never finished works
  again after two minutes.
* **A name created again starts clean:** the default number of configs, and no
  relay devices of the earlier client (also one revoked with `bin/revoke.sh`).
* `/acme/` is rate limited per address; phones enrolling are not affected.
* Less database work: the relay history writes only what changed and prunes
  hourly; client actions read one client instead of all.

## 2.12.2 - 2026-11-27

* **ACME account answer per RFC 8555**: the account object now carries its
  required `orders` URL, and the account and its order list can be read back.
  An iPhone installing a one-device relay profile reported "failed to
  establish account".

## 2.12.1 - 2026-11-27

* **One-time links no longer die on the phone's second fetch.** iOS downloads a
  relay profile twice (Safari, then the profile installer); the second request
  found the link used and the phone said it had expired. A used link now hands
  out the same file for 10 minutes: the same relay profile (no second device),
  the same Xray key page (no second key), the same OpenVPN file. Then it is
  dead as before. A download that fails leaves the link unused.

## 2.12.0 - 2026-11-27

* **Bot: «Мои подключения».** A person sees their Apple relay devices and Xray
  keys ("2 из 2", installed or issued when, last seen) and removes one with
  *Удалить* and a confirmation, which frees its place for a new one. The
  button shows when relay profiles are bound to one device or Xray is on.

## 2.11.0 - 2026-11-27

**One number of configs per client**, for device-bound Apple relay profiles and
Xray keys together (README, *Configs per client*).

* **Configs per client** (Settings → Apple relay, default 2) and the client's
  own number on its page. With every place taken, downloads, keys and one-time
  links are refused in the UI, the personal portal, the one-time page and the
  bot. The default of 2.10 for relay devices alone was 5: a saved value stays.
* **Xray: one key per issued link.** Each link from the bot, a share link or
  the new **New Xray key** button makes its own key (a 3x-ui client
  `<name>~<suffix>`); the client page lists the keys with **Show** and
  **Remove**. The single key a client had before stays and counts as one.
  Xray still gives internet only.
* The client page shows relay devices and Xray keys in one list, with how
  many places are in use.

## 2.10.0 - 2026-11-27

**Apple relay profiles that work on one device only** (Settings → Apple relay,
off by default; README, *One device per profile*). Tested on iOS 18.7 with
`tests/iphone/`.

* A bound profile makes the device create its key in the Secure Enclave and
  fetch a certificate from this server over ACME (`/acme/` on the website
  hostname) with a one-time code. A copy of the file is refused on any other
  device, and iOS then installs nothing of it.
* The relay asks every direct TLS connection for a client certificate and the
  policy service accepts a bound profile's credential only together with its
  device's certificate.
* **Devices per client** (default 5); the client page lists each device with
  when it was last seen, and removes one; the older, unbound profiles of a
  client can be revoked on their own.
* One-time links and the personal portal say when a client has as many
  devices as allowed.
* The profile signer signs bound profiles for its own ACME directory only
  (`PROFILE_SIGNER_ACME_DIRECTORY`, Traefik 1.4.0). Switching the option on
  checks the signer and the public `/acme/` route first.
* `RELAY_CLIENT_CERTS` (`APPLE_RELAY_CLIENT_CERTS` in `.env`): `request`
  (default), `off`, or `log` for test instances.

## 2.9.6 - 2026-11-27

* **Builds no longer read runtime folders.** `config/acme/` (the relay
  certificate's ACME account keys), `config/router/` and `xui/` are left out of
  the Docker build context. Before, building an image as a user who cannot read
  them stopped with "open config/acme/accounts: permission denied", and the
  keys went into the build context of every image.

## 2.9.5 - 2026-11-27

A test for binding an Apple relay profile to one iPhone (`tests/iphone/`, see its
README). Nothing changes for installed profiles or the running relay.

* **Relay: three switches for a second, test instance** (all off by default):
  `RELAY_CLIENT_CERTS=log` asks each connection for a client certificate and
  logs what it presented (HTTP/2 and HTTP/3), `RELAY_ADMIN_BIND` moves the status
  listener off 127.0.0.1:8446, `RELAY_TEST_ORIGIN` serves the same credentials
  under the test instance's own address.
* **`tests/iphone/run.sh`** starts that relay on 8463 and a throwaway ACME server
  on 8464, builds test profiles (token, PKCS#12, ACME with a Secure Enclave key,
  ACME with attestation) and collects what the phone did into a report.

## 2.9.4 - 2026-11-27

* **Shorter bot replies.** Each link comes with two or three plain sentences
  instead of a numbered list; the greeting, password and "no access" replies
  are shorter too.

## 2.9.3 - 2026-11-27

* **Bot texts rewritten in plain Russian.** No emoji; one action per step,
  naming what the person sees on the screen; what to do when a step fails
  (OpenVPN: download the file; Apple Relay: open in Safari, not inside
  Telegram). Buttons are now OpenVPN, Apple Relay, Xray, «Пароль от сайта»,
  «Мой доступ», «Помощь»; the buttons of 2.9.2 and the English ones still work.

## 2.9.2 - 2026-11-26

The Telegram bot and the pages of one-time links speak Russian, step by step.

* **Bot**: Russian menu (🔐 OpenVPN, 🍏 Apple Relay, 🚀 Xray, 🔑 Пароль от
  портала, ℹ️ Мой доступ, ❓ Помощь), a welcome that says which method suits
  which device, and numbered steps with each link (which app, what to tap,
  Safari for Apple Relay). Telegram's "/" menu lists the commands in Russian.
  Old English buttons and the slash commands keep working. Admin notices and
  the test message are Russian too.
* **Link pages** (OpenVPN, Apple Relay, Xray key) are Russian, with the steps.
  A used, expired or unknown link shows a short page ("Ссылка
  недействительна…") instead of an API error.

## 2.9.1 - 2026-11-26

* **The Telegram bot answers.** Its polling request passed Telegram's
  long-poll `timeout` and the HTTP timeout under the same name, so every
  `getUpdates` failed (log: `got multiple values for keyword argument
  'timeout'`) and the bot never saw a message. Saving the token worked because
  that check uses `getMe`. A test now runs the real polling loop over HTTP.

## 2.9.0 - 2026-11-26

* **Settings → Telegram**: the bot token (never shown again; a saved token
  wins over `OVPN_TELEGRAM_BOT_TOKEN`, a wrong one is refused) and your chat
  ID, with *Send test message*. A new token applies without a restart.
* **Admin notices**: people the bot does not know are told their Telegram ID,
  and your chat hears about each of them (once an hour per person) and about
  every newly linked account.
* **The 3x-ui panel on the web**: the gateway file carries its random path and
  address, and traefik 1.3.0 serves it at
  `https://<OpenVPN hostname>/<panel path>/` to trusted networks; **3x-ui ↗**
  in the sidebar. `XUI_LISTEN` now defaults to every address, and the panel
  sends no HSTS for the shared hostname.

## 2.8.0 - 2026-11-26

Xray through 3x-ui, as a third way in.

* **`xui` service**: 3x-ui 3.11.0 on the host network. Its panel listens on
  this server only (`XUI_LISTEN`, `XUI_PORT`); the first start prints a random
  login, switches the subscription server off and hands the UI an API token in
  `xui/openvpn-ui.json`.
* **Settings → Xray**: choose the inbound made in the panel. The UI keeps one
  3x-ui client per client (comment `openvpn-ui`), ending with its certificate;
  revocation, deletion and a reused name remove it, an hourly check tidies up.
* **Xray keys** through Share link (profile *Xray*) and the bot's **Xray**
  button: a one-time page with the `vless://` key and its QR code.
* **Internet only**: a routing rule blocks private ranges, pushed routes and
  this host's networks on that inbound, for everyone.
* Backups (UI archives and `backup.sh`) include `xui/`.
* The web UI calls itself *Access server* (page title, sidebar, sign-in).

## 2.7.0 - 2026-11-26

A Telegram bot hands out access; portal passwords come from it.

* **Telegram bot** (`OVPN_TELEGRAM_BOT_TOKEN`, off when empty). The admin
  enters a client's Telegram username under **Telegram & portal**; the first
  message from that username links the Telegram account, which alone is
  answered from then on. The bot sends one-time links (one hour) to the
  OpenVPN and the Apple relay profile, a new portal password, and the status of
  the access. Private chats only, 20 links or passwords an hour per account,
  every action in the event log as `telegram`. Long polling: no port to open.
  A client created again under a reused name starts without a Telegram
  account; a disabled portal login comes back when the client asks the bot
  (revoke the client to cut access).
* **Portal passwords are generated.** A client cannot choose or change its own
  password any more; the bot (or **New password** on the client page, shown
  once) issues a new one and ends the earlier sign-ins. A new login's username
  is the client name; existing logins keep theirs. The admin dialog has no
  password field any more.

## 2.6.0 - 2026-11-26

One-time profile links that work for people outside the network.

* **Links use the public website hostname.** They are built on
  `https://<website hostname>` from Settings → Network; `OVPN_PROFILE_BASE_URL`
  still overrides it. Before, without that variable, a link carried the
  address the admin happened to use (often a LAN address), which other people
  could not open. Needs traefik 1.2.0, which routes `/p/` of that hostname
  from anywhere.
* **Relay profiles can be shared.** Share link offers OpenVPN or Apple relay
  when relay profiles are on. A relay link opens a page with *Install the
  profile* and hands out the signed `.mobileconfig` once.
* **Guests connected to the VPN can open links.** The guest portal listener
  refused `/p/`.

## 2.5.2 - 2026-11-21

Two relay changes aimed at long waits on phones (not yet confirmed on a phone).

* **A phone is told at once when its HTTP/3 connection is gone.** The relay
  forgets a connection after 90 s without an answer (a locked phone) and on a
  restart. It did not answer packets of such a connection, so the phone kept
  sending until its own timeout. Now it answers with a QUIC stateless reset,
  also after a restart (the reset key is derived from the certificate's
  private key).
* **UDP to the router's FakeIP range is refused** (`APPLE_RELAY_UDP_REFUSED`,
  default `198.18.0.0/15`; `off` refuses nothing). The router's proxy carries
  TCP only, and the relay accepted every such QUIC flow that then got no
  answer. Apps now go to TCP without waiting.

## 2.5.1 - 2026-11-19

Speed on lossy networks (mobile data, weak Wi-Fi).

* **BBR for TCP from this host.** At start the container asks the host for
  BBR congestion control (`OVPN_TCP_CONGESTION`, default `bbr`; empty leaves
  the host's choice). It serves the relay over HTTP/2 and OpenVPN's TCP
  fallback. Where the container may not set it, the log gives the one host
  command.
* **`OVPN_MSS` is 1320 by default** (was 1400). 1400 fits only a full
  1500-byte path; on mobile networks that carry less, encrypted packets were
  fragmented. Set `OVPN_MSS=1400` to keep the old value.
* The Relay page counts UDP packets dropped because they were too large for
  the phone's HTTP/3 path (`relay_udp_oversize_drops_total` in `/metrics`).

## 2.5.0 - 2026-11-18

The Apple relay without the gateway in its path.

* **HTTP/2 straight to this server.** The relay serves HTTP/2 over TLS itself
  on TCP 8443 (`APPLE_RELAY_HTTP2_TLS_BIND`), with the certificate HTTP/3
  already uses, next to HTTP/3 on UDP 8443. Profiles list HTTP/3 first and
  HTTP/2 as the fallback at one address, so installed profiles keep working;
  forward TCP and UDP 8443 from the router to this server. The plain backend
  for the gateway (8444) stays open.
* **The relay's certificate renews itself.** A new `relay-cert` service runs
  lego (the ACME client inside Traefik) with the DNS challenge at the DNS
  provider and the same service account as the gateway's Traefik
  (`RELAY_CERT_DOMAIN`, `ACME_EMAIL`, `ACME_DNS_PROVIDER`, `SELECTELV2_*` in
  `.env`), checks twice a day, and hands a renewed certificate to the relay,
  which loads it within 30 s. No more copying from the gateway. The TXT
  record stands for `ACME_DNS_WAIT` (120 s) before Let's Encrypt checks it:
  its checks from several places otherwise met resolvers still holding the
  name's previous answer.
* The Relay page shows the certificate (names, issuer, days left) and whether
  HTTP/2 is served directly or through the gateway.
* **Settings, redone.** Sections in a side list (a menu on a phone) with
  deep links: Public addresses, Apple relay, Guests, VPN network, Gateway,
  Router, Account. One action bar names the unsaved sections and what they
  need (save, VPN restart, gateway file) and leads with the right button;
  leaving with unsaved changes asks first. Long help is folded away.

## 2.4.1 - 2026-11-18

* **HTTP/3 always on.** Every Apple relay profile now carries the HTTP/3
  address (UDP, straight to this server) next to HTTP/2 (through the
  gateway) whenever the relay serves HTTP/3, which is the default
  (`APPLE_RELAY_TRANSPORT=http2+http3`). The "Add HTTP/3 to new Apple relay
  profiles" switch is gone; Settings → Network shows whether the HTTP/3
  listener is open. One address and one credential: profiles installed
  before keep working over HTTP/2, and a device gets HTTP/3 when its profile
  is downloaded again. HTTP/3 needs UDP 8443 forwarded from the router to
  this server.

## 2.4.0 - 2026-11-18

### Traffic by podkop section
* For each client, OpenVPN and Apple relay traffic per podkop section of the
  LAN router (youtube, meta, main, ..., direct), on the dashboard, the client's
  page and the client's portal, for any period. Totals are kept for good,
  the domains behind them for 7 days.
* The OpenVPN container records the end of every VPN client connection with
  its bytes (`log/flows.log`, conntrack); it needs
  `net.netfilter.nf_conntrack_acct=1` on the host.
* The relay reports the address it connected to for every connection.
* **Settings → Router**: the router's SSH address and a key that may run only
  `podkop-agent sections` (podkop-agent 0.27 or newer).
* The server checks the router by itself every 5 minutes, traffic or not:
  the card shows whether it answers, the agent's version, its sections and
  address ranges. The router going silent and coming back are events, and the
  traffic cards say so while it is silent.

### Clients page
* One **Download** button per client with a menu (OpenVPN config, Apple
  relay, share link).
* A traffic sparkline and the client's top podkop section for the period.
* **Activity**: how long an online client is connected and through what; the
  last sighting for the others.
* Filters show their counts; the filter and the sort are remembered.
* Revoked and expired clients are folded under "Show N inactive".
* Select several clients to make them guests, give full access or revoke
  them at once.
* Cards instead of a table on a phone.

### Access
* Changing a client between guest and full access now applies to OpenVPN at
  once, as it already did to the relay: connected devices are reconnected
  and get an address from the other range. Before, an OpenVPN device kept its
  old access until it reconnected by itself.

* The same guest rules on both ways in, where they differed:
  * relay guests get no IPv6, as OpenVPN guests never did (the guest rules
    are IPv4);
  * the routes `server.conf` pushes are closed to relay guests also before
    the network settings were ever saved;
  * the relay reads its host's networks again every half a minute, not only
    when it starts;
  * nobody reaches the limited broadcast address, 240.0.0.0/4 or 0.0.0.0/8
    through the relay.

### Fixes after a review
* Traffic by section went to the next client that got the same VPN address
  when a connection of the previous one was forgotten by the kernel later.
  With `net.netfilter.nf_conntrack_timestamp=1` on the host (the container
  tries to set it and warns otherwise) a connection belongs to the client
  that had the address when it began.
* Connections written to `log/flows.log` just before its rotation are no
  longer lost.
* Relay, HTTP/2: the connection's upload window is 16 stream windows again
  (32 MB): four uploads to slow destinations could hold every other upload
  of the same device.
* Relay, HTTP/3: the answer to CONNECT-UDP carries `Capsule-Protocol: ?1`
  as on HTTP/2; the UDP socket gets the same 1 MB read buffer.
* `APPLE_RELAY_TRANSPORT=both`, which the relay accepts, no longer keeps the
  UI from starting.

## 2.3.0 - 2026-11-18

Installed OpenVPN and Apple relay profiles keep working; no profile has to be
handed out again. Upgrade with `git pull` and `docker compose up -d --build`.

### Apple relay: speed
* **HTTP/3 next to HTTP/2.** The relay serves both at once
  (`APPLE_RELAY_TRANSPORT=http2+http3`, now the default). HTTP/3 starts when
  `relay-tls/` holds the certificate and reloads a renewed one without a
  restart; without the files only HTTP/2 serves, as before. With **Add
  HTTP/3 to new Apple relay profiles** (Settings → Network, off by default) a profile
  carries the address for both. Needs UDP 8443 forwarded to this server; see
  the README.
* Uploads over HTTP/2 were capped by a 256 KB stream window: about 40 Mbit/s
  at 50 ms round trip and 20 Mbit/s at 100 ms. The window is 2 MB now (measured
  21 → 159 Mbit/s at 100 ms in the benchmark).
* Limits raised from 256 flows (64 per client) to 2048 (512 per client), and
  from 256 to 512 streams per HTTP/2 connection. A profile sends every
  connection of a device through the relay and a client's devices share the
  limit; above it connections are refused with 503
  (`relay_flow_endings_total{reason="client_capacity_reached"}` in `/metrics`
  shows whether that happened).
* UDP over HTTP/2 (QUIC to websites) is forwarded in bursts instead of one
  flush per datagram (about twice the throughput in the benchmark).
* The policy service keeps its HTTP and PostgreSQL connections instead of a new
  database login for every check; DNS answers are shared between simultaneous
  connections and reused for 20 seconds.
* HTTP/3 UDP traffic is counted (it was shown as "uncounted").

### Clients, sessions and traffic: OpenVPN and relay together
* The **Clients** and **Sessions** pages and the dashboard cover both: traffic
  per client and source, one session list, "online" and "last seen" from
  either. The Relay page keeps the service matters (state, listeners, limits,
  live connections, profile signing).
* **Relay connections** on the client page: every finished relay connection
  of the last 7 days (time, destination host and port, result, duration,
  bytes), kept in the database and deleted after 7 days. Clients see their own
  in the portal.
* Relay traffic is in the traffic charts and totals; relay sessions recorded
  before the upgrade are added once, at the time of their last activity.
* **Periods** are calendar ones: today, yesterday, this week, this month, last
  month, all, or two dates; the exact bounds are shown. The API still accepts
  `24h`, `7d`, `30d`, `90d`.
* Counters corrected: "online" counted OpenVPN connections, so a certificate
  on two devices counted twice and relay users not at all; the dashboard's
  session and client numbers counted raw OpenVPN connections (every phone
  reconnect). They now count clients, and visits plus relay sessions.
* API: traffic objects gain `vpn` and `relay` parts; `/api/overview` `totals`
  has `clients`, `vpn_clients`, `relay_clients`, `vpn_visits`,
  `vpn_connections`, `relay_sessions` (`totals.sessions` is gone);
  `/api/sessions` takes `via=vpn|relay|all`; new
  `/api/clients/{name}/relay-flows`.

### Guests
* Settings → Network → Guests shows the gateway file's `portal_listener` and
  `guest_links` entries to copy, and **Check guest access** tests the portal
  and each link from this server through the portal listener (404 = the
  gateway file is not applied yet).

### Versions
* OpenVPN 2.7.9 (signature verified), Alpine 3.24.4, PostgreSQL 18.7, Go
  1.26.11, quic-go 0.64.1, golang.org/x/net 0.63, FastAPI 0.163.2, psycopg
  3.3.9, CI Traefik 3.7.19.
* Not taken: Go 1.27 (its HTTP/2 server closes connections on shutdown without
  GOAWAY and two relay tests fail), quic-go 0.65 (masque-go 0.6.0 does not
  build against it) and Python 3.15 (not tried; the images stay on 3.14).
* The speed figures are from a local benchmark with an emulated round trip;
  HTTP/3 was tested with a Go client, not on an Apple device.

## 2.2.0 - 2026-11-04

* **Guests get the internet again**, through this server and therefore through
  your LAN router's filtering (podkop) and DNS. They still reach nothing local:
  no LAN, no private ranges, no pushed route, no other VPN client, not this
  server. Of your websites they open only their portal and the guest links.
  Full-access clients are unchanged.
* OpenVPN guests: only HTTPS to the gateway's portal-listener address is
  redirected to the portal listener (2.0 redirected every HTTPS connection).
  Blocked: private ranges, the host's own networks and the pushed routes.
* Relay guests: the relay pins the portal and guest-link hostnames to the
  portal listener as before; anything else is resolved with the host's DNS and
  allowed unless it is local (private ranges, `100.64/10`, the relay host's
  networks, the routes in Settings → Network: the policy's new `blocked_cidrs`).
  Guest relay profiles send everything through the relay, like full-access
  ones; **guests download their relay profile once more** after the upgrade.
* Upgrade: `git pull`, `bin/upgrade-relay.sh` and `docker compose up -d --build`
  (the guest firewall is in the OpenVPN image).

## 2.1.0 - 2026-11-04

* **One sign-in for administrators and clients**, at `/` and `/portal`; each
  account lands on its own page. Administrator accounts still cannot sign in
  (or use a session) through the guest portal listener.
* **Guest links**: Settings → Network → Guests takes pages under your domain
  that guests may open besides their portal, each as "this page and below" or
  "the whole website". They reach the relay policy, the guest relay profiles
  (`MatchDomains`), the guests' portal page and the gateway file (`guest_links`).
* The sign-in page showed no title on phones.
* The relay's `/readyz` reported ready up to a second before its client
  listener was open, so a check right after startup (CI, `bin/upgrade-relay.sh`)
  could still see refused connections. It now waits for the listener too.

## 2.0.0 - 2026-11-04

A large release: PostgreSQL, the Apple Network Relay, a personal portal for
clients, and guests that reach nothing but that portal. Upgrade with
`bin/upgrade-relay.sh` **and** `docker compose up -d --build` (see *Upgrading
to 2.0* in the README), then apply the new gateway file.

### Guests: the personal portal only
* **Guests have no internet any more.** An OpenVPN or relay guest reaches
  only its personal portal (`https://openvpn.<domain>/portal`: password and
  profile downloads). Full-access clients are unchanged.
* OpenVPN guests get the pushed DNS servers; every HTTPS connection they open
  is redirected to the gateway's portal listener, everything else is dropped.
  No list of the portal's DNS answers is needed any more.
* Relay guests may open only the portal hostname on TCP 443, pinned to the
  portal listener. Their profiles route only that hostname through the relay,
  so the device keeps its own internet while the profile is installed.
* The portal listener serves only the portal pages (`X-OpenVPN-Portal-Only`),
  even to a browser with an administrator cookie.

### Apple Network Relay
* Per-client `.mobileconfig` profiles (`com.apple.relay.managed`) next to the
  OpenVPN ones, for the relay service in `relay/`: CONNECT and CONNECT-UDP over
  HTTP/2 behind Traefik, or direct HTTP/3.
* Access follows the client's OpenVPN role, certificate validity and a
  separate per-client credential (revocable on the client page); open flows
  are re-checked every 5 seconds.
* Downloads are CMS-signed by default with the gateway's certificate (the
  signer runs on the gateway; private keys never leave it).
* An independent `relay-policy` service with a read-only database login
  authorizes the relay, so UI restarts do not interrupt it.
* Relay page: sessions kept for a year, live connections per client, the
  reason of every refusal or failure, limits and readiness.

### Personal portal
* Portal logins per client (**Portal access** on the client page): download
  the own OpenVPN and Apple relay profiles, see the own relay activity, change
  the password. Every administrator API refuses portal sessions.

### Network settings
* One **Settings → Network** form for the public addresses, the guest portal
  listener, the gateway addresses and the VPN network, with address detection
  and a **Save and download gateway file** button. The gateway file
  (`network.private.json`, version 2) is applied with
  `./manage setup --network-file` in the Traefik repository.
* Removed: the LAN and "blocked for guests" lists, the portal DNS answers,
  the portal source list and the relay's LAN list. Settings saved by earlier
  development builds are read and upgraded.

### Storage and operations
* PostgreSQL 18 replaces SQLite. `bin/upgrade-relay.sh` imports an existing
  database in one verified transaction and keeps the SQLite file;
  `bin/setup-env.py` generates the database passwords.
* `bin/recover-checkout.py` repairs a `git pull` that stopped on permission errors.
* Backups contain a PostgreSQL dump; older archives can still be restored.

### UI
* The single 1,350-line `app.js` is split into `core.js`, `admin.js`,
  `relay.js`, `settings.js`, `portal.js` and `app.js`; asset URLs carry
  content hashes, so a rebuilt UI is never served from a stale cache.

### Fixed
* The relay-policy service restarted itself whenever `server.conf` was
  replaced on disk; it no longer reads `server.conf` at all.
* CI: the relay stack test failed on current Docker (static addresses need an
  explicitly configured subnet).

## 1.6.0 - 2026-10-02

A security and reliability release, from a review of the whole service.

### Security
* **Guests could reach a network the server pushes a route to.** The guest
  rules covered `HOME_SUB` and the private ranges, but not `203.0.113.0/24`
  from `server.conf`. Guests are now blocked from every pushed route.
* **IPv6 from VPN clients was not filtered.** All firewall rules were IPv4.
  With kernel offload (DCO) a client that ignores the pushed `block-ipv6`
  could reach the server host over the tunnel's IPv6 network, guests
  included. `ip6tables` now drops what arrives from that network.
* **The admin login throttle could be reset and raced.** 5,001 attempts with
  made-up user names wiped all counters, and requests sent in parallel all
  passed before the first failure was counted. An attempt is now counted
  before it is checked, the oldest counters are dropped instead of all of
  them, and an address is limited as a whole (20 failures), whatever names it
  tries. An unknown user name takes as long to refuse as a wrong password.
* **An admin session could become root.** The configuration editors accepted
  any OpenVPN directive, including the ones that run a program (`up`,
  `plugin`, ...) or write to another file (`log-append`), and the easy-rsa
  variables are a shell script. The editors now refuse to add or change such
  lines, reading each line the way OpenVPN's own parser does; lines already
  in the file stay. See *Security notes* in the README
  for what the UI container can still do.
* **One certificate could fill the server.** A certificate now gets at most
  `OVPN_MAX_DEVICES` (10) connections at a time; a device over the limit is
  refused (and has to be reconnected by hand) and listed under the rejected
  attempts.
* **Guests could run out of addresses.** A client that OpenVPN turned away
  after its address was reserved kept the reservation until the next restart.
  Reservations without a connected client are now released within two
  minutes.
* The connect script refuses clients when its settings file is missing,
  instead of handing guests a full-access address.
* 2FA for VPN clients: the secrets file is readable only by the user OpenVPN
  runs as (it was world-readable), five wrong codes in a row cost a five
  minute wait, and a used code is remembered for its whole validity.
* Password hashes use scrypt with N=2^15, r=8, p=3 (one of the parameter sets
  OWASP lists); an existing hash is replaced at the next login. At most two
  hashes are computed at a time, so a flood of logins cannot exhaust memory.
* A client name with a trailing newline passed validation.

### Added
* **Encrypted backups.** With an [age](https://github.com/FiloSottile/age)
  public key in `OVPN_BACKUP_RECIPIENT`, the daily archives are written as
  `.tar.gz.age`; only the private key, kept off the server, opens them.
  `backup.sh -i <key file> -r ...` restores from one.
* **One-time links open a page.** A link now shows a page with *Open in
  OpenVPN Connect* and *Download*, and the profile is behind
  `/p/<token>/download`. A messenger that fetches the link for a preview no
  longer uses it up, and a link is spent only when the profile was delivered.
* **Self-repair.** The UI exits when it stops answering its own health check
  and Docker starts a fresh one (Docker alone only marks a container
  unhealthy; this is what kept the UI hung for hours before 1.4.1). The
  health check also fails when the thread that records sessions has stopped.
  The entrypoint restarts an OpenVPN that no longer writes its status file.
* The end-to-end test covers guests and the firewall, two devices on one
  certificate, the device limit, revocation, the UI-triggered restart,
  firewall repair, encrypted backups and an interrupted first start.
* The weekly upstream check also covers the Python packages.

### Changed
* The firewall rules are rebuilt every time OpenVPN starts, not only when the
  container starts: changing the pushed DNS server in the UI and pressing
  **Restart** used to leave the guest DNS rule pointing at the old server.
  They are also checked once a minute and installed again if a firewall
  reload on the host removed them.
* `OVPN_STRICT_FORWARD=0` now accepts traffic to and from the tunnel instead
  of installing no rule at all (which blocked the VPN under Docker's `DROP`
  policy).
* Python packages are pinned with file hashes (`ui/requirements.txt`,
  generated from `requirements.in`). FastAPI 0.142.2.
* The audit log keeps one year.

### Fixed
* A failed log rotation (full disk) ended the entrypoint and with it the
  container, which then restarted into the same failure.
* A stop signal during the pause before an OpenVPN restart started OpenVPN
  again and Docker had to kill the container; a stop signal during the first
  start could leave a CA without a server certificate, after which OpenVPN
  never started. Both are handled, and a missing server certificate is built.
* The collector thread could die on a database error and leave a UI that
  looked healthy and recorded nothing; after a failed write it now reloads
  its state from the database.
* A failed `COMMIT` left the database connection in a transaction, and every
  later write on it failed.
* The live stream of a signed-out session kept running.
* Two PKI operations at once (a double click on **Create**, a backup during a
  renewal) could collide; they now run one after the other.
* A static IP such as `10.8.0.07`, or a mistyped network in `server.conf`,
  made pages fail with a server error.
* The UI read the management password once, at start; on a first start it
  could come up before the server had written it.
* Backups failed on a network share that does not take `chmod`.
* The egress interface was taken from the fifth word of the default route,
  which is wrong for a route without a gateway.
* README and `genclient.sh` still described guests as "a static IP in the
  guest range".

### Upgrade notes
* `git pull && docker compose up -d --build`.
* One-time links made before the upgrade no longer import by QR code or
  `openvpn://` link (they now open the page); make new ones.
* If some certificate is in use on more than 10 devices at once, raise
  `OVPN_MAX_DEVICES` in `docker-compose.yml`.
* If you added a `GUEST_BLOCK` line for `203.0.113.0/24`, it is no longer
  needed (and does no harm).
* Not changed: kernel offload (DCO) stays on. OpenVPN 2.7.7 has an open bug
  in it that can end the server process (it restarts within seconds); the
  README says when to turn DCO off.

## 1.5.0 - 2026-10-02

### Added
* **How every session went.** A session now records the device (platform and
  client version), the protocol (UDP or the TCP fallback) and how it ended:
  *left* (the client said goodbye), *timed out* (it vanished), *closed* (a TCP
  connection ended). The UI reads this from `openvpn.log`; a connection shorter
  than the 5 s between two status files, which was not recorded at all before,
  is recorded from the log.
* **Connection quality** on the Sessions page: per client and time range, the
  number of sessions, their median length, the share under a minute, the
  endings and the share over TCP.
* **Visits.** A phone reconnects hundreds of times a day, so 100 sessions
  covered only a few hours. Reconnects of one client from one address at most
  15 minutes apart are now shown as one visit, on the Sessions page (**Merge
  reconnects**, on by default) and on the client page; **Every session** shows
  them one by one.
* **Daily backups.** The UI writes `backups/openvpn-backup-<time>.tar.gz` once
  a day and keeps 14 (`OVPN_BACKUP_KEEP`): configuration, PKI, profiles, 2FA
  secrets, static IPs, guests, `.env` and a consistent snapshot of the
  database. The Server page shows the last one and has **Back up now**; the
  dashboard warns after three days without one.
* **TCP segment size clamp** (`OVPN_MSS`, default 1400, `0` = off) in the
  firewall. With kernel offload (DCO) on Linux the data packets never pass
  through OpenVPN, so its `mssfix` did nothing on the server side.
* README: why phones make many short sessions, and the two OpenVPN Connect
  settings that change it.
* An end-to-end test (`tests/e2e/run.sh`) that runs the server, the UI and real
  clients inside one Docker-in-Docker container; GitHub Actions runs it and
  the unit tests on every push. A weekly job opens an issue when a newer
  OpenVPN, easy-rsa or Alpine release exists.

### Changed
* VPN connections are no longer written to the audit log, where they buried
  what admins did (about 2,000 lines a day against 100 shown). They are
  sessions. The connection lines already in the audit log are removed on the
  first start.
* `backup.sh`: `-y` skips the question (for cron), `-r` also restores from an
  archive written by the UI, and refuses to run while the service is up or
  when the backup does not exist.

### Fixed
* `backup.sh` left out `guests/`: after a restore every guest had full access.
* `backup.sh` copied the database as files while the UI was writing to it; such
  a copy can be torn. It now takes a snapshot.
* After an upgrade a browser could keep running the previous release's script
  against the new API for hours. The page now asks for the script and styles
  of its own version.
* Phone-width layout: the sign-out and theme buttons were missing, chart labels
  overlapped, the range buttons broke into two lines, the navigation showed a
  scrollbar and cut off its last icon, and table cells wrapped into columns of
  single words. On the dashboard the throughput tile was shorter than its
  neighbours.
* `server.conf` said the OpenVPN defaults size TCP segments to fit the path;
  with DCO they do not (comment corrected, see the clamp above).

### Upgrade notes
* `git pull && docker compose up -d --build`. The database is upgraded on the
  first start. Sessions recorded before this release have no device or ending.
* `server.conf` changed in a comment only.
* `backups/` appears next to `server.conf`, the first archive a minute after
  the start. The archives contain the CA key (readable by root only) and sit
  on the same disk as the server: keep a copy on another machine, see the
  README.
* The MSS clamp is on. OpenVPN Connect and the Windows client already lower
  the segment size on their side, so for them nothing changes.

## 1.4.2 - 2026-09-27

### Changed
* Corrected network and DNS behavior. Deployment-specific values are omitted.
## 1.4.1 - 2026-09-27

### Fixed
* **The UI stopped answering after some hours** and Docker marked it
  unhealthy. Every open live stream (`/api/stream`, one per browser tab or
  reverse-proxy connection) held one of the 40 worker threads, so about 40
  streams stalled every page and `/healthz` for up to 15 s; closed streams also
  stayed subscribed. The stream now runs on the event loop and holds no
  thread: 200 open streams leave `/healthz` at under 10 ms.
* **Duplicate IPv6 addresses.** A pushed IPv4 address (guests, static IPs)
  left OpenVPN's IPv6 pool out of step, so two devices could get the same
  `fd00:8::` address ("MULTI_sva: WARNING: if --ifconfig-push is used for
  IPv4 ..."). `client-access.sh` now pushes an IPv6 address derived from the
  IPv4 one (`10.8.0.129` -> `fd00:8::a08:81`).

## 1.4.0 - 2026-09-27

### Added
* **One certificate on several devices**, each with its own address:
  `bin/client-access.sh` (client-connect) gives every device of a guest a free
  address from the guest range, and a static IP to the first device only.
  Guests are now a marker (`guests/<name>`) instead of a static IP; 1.3 guests
  are converted on start. Pool `10.8.0.2-99`, static IPs `10.8.0.100-127`.
* **Full access / Guest switch** on the client page.
* **One-time profile links** (Share link): a link valid once, for 1 h to 7 days,
  with a QR code of its `openvpn://import-profile/` form for OpenVPN Connect.
  Only `/p/` has to be public (`OVPN_PROFILE_BASE_URL`).
* **Rejected connection attempts** (revoked or expired certificate, unknown
  control channel key, wrong 2FA code) read from the logs, on the dashboard
  (24 h) and the client page (30 days).
* **Control channel key per client** (`tls-crypt-v2`), switched on the Server
  page. Off by default: the shared key and all current profiles keep working
  until you switch.
* DNS is also pushed as `dns server` (OpenVPN 2.6+, Connect 3).
* IPv6 no longer leaks around the tunnel: it is routed into it (private
  `fd00:8::/64`) and answered there with "no route" (`block-ipv6`). Verified
  with a client that has IPv6: before, public IPv6 left through its own link.

### Fixed
* Sessions named `UNDEF`: OpenVPN lists connections still in the TLS
  handshake without a name; they are no longer recorded, and old rows are
  removed.
* A client created again under an earlier name inherited that name's history.
  History now belongs to a certificate: a new certificate starts a new one, the
  old one stays as "name (earlier)", and renewals keep it. Data merged by
  earlier releases is split once, by the certificates' public keys.
* A client created again under an earlier name also inherited its static IP,
  guest access and 2FA secret.
* The "`duplicate-cn` and `client-config-dir`" warning: static IPs are applied
  by the connect script now.

### Upgrade notes
* Existing certificates and profiles keep working; nothing has to be handed
  out again unless you switch to per-client keys on the Server page.
* `server.conf` changed (`client-connect`, pool `10.8.0.2-99`, IPv6 lines,
  `dns` push). If you edited it on the server: `git stash && git pull &&
  git stash pop`, then `docker compose up -d --build`.
* A static IP inside the new pool (`10.8.0.2-99`) is listed on the dashboard;
  move it to `10.8.0.100-127`.

## 1.3.1 - 2026-09-26

### Fixed
* **Connected clients had no traffic after a restart with kernel offload
  (DCO).** An ovpn interface outlives an OpenVPN that did not exit cleanly;
  under host networking the next start found `tun0` taken, opened `tun1`, and
  replies to clients were routed into the dead `tun0`. The entrypoint now
  removes its own leftover ovpn interfaces (no IPv4 address, or the server's
  tunnel address) before every start.
* Client profiles fell back to the template's `127.0.0.1` when
  `config/client.conf` was reset (e.g. by a git checkout) while
  `OVPN_PUBLIC_HOST` was unchanged; the public host is now applied again.

### Changed
* Pushed DNS server: `203.0.113.1`.

## 1.3.0 - 2026-09-26

### Added
* **UDP with a TCP fallback in one profile.** OpenVPN listens on 1197/udp and
  1196/tcp at once (2.7 multi-socket `local` lines). Profiles carry a `remote`
  line per socket, UDP first, and `server-poll-timeout 10`, so a client whose
  UDP is blocked switches to TCP within about 10 s (verified end to end).
  Settings has a public port per protocol; editing the `local` lines rewrites
  the profiles. `OVPN_PUBLIC_PORT` is gone (ports default to the listening ones).
* **Full access / Guest switch** in the New client dialog. A guest gets the
  next free address from `GUEST_SUB` automatically; a full-access client may not
  take a guest address.

### Fixed
* Corrected network and DNS behavior. Deployment-specific values are omitted.
* easy-rsa 3.2.7 (signature checked with the pinned maintainer key), Alpine
  3.24.2, Python 3.14 for the UI, uvicorn 0.54.0. OpenVPN 2.7.7, FastAPI and
  segno were already current.

### Upgrade notes
* Forward 1196/tcp to the server as well (and open it in the host firewall),
  then hand out the profiles again so clients learn the TCP fallback.

## 1.2.0 - 2026-09-26

### Upgrade notes
* Guests now use static IPs from `10.8.0.128/25`, inside the tunnel subnet:
  give existing guest clients a new static IP in the UI (the dashboard lists
  the ones OpenVPN cannot hand out). No new profiles are needed.
* Rules from earlier releases were appended straight to `FORWARD`/`POSTROUTING`
  and stay until the host reboots or its firewall reloads; they are harmless.

### Fixed
* Guest static IPs from the separate `10.8.1.0/24` never worked with
  `topology subnet`: OpenVPN only accepts addresses inside the `server`
  network, and clients got a gateway outside their own subnet. The subnet is
  now split: pool `10.8.0.2-127`, guests `10.8.0.128/25` (`nopool` +
  `ifconfig-pool`). The UI rejects static IPs outside the subnet, inside the
  pool or already taken.
* Guests could reach the server host itself (SSH, the web UI, ...), other VPN
  clients and private networks; they are now limited to the internet and the
  pushed DNS servers, which were blocked before because they sit in `HOME_SUB`.
* Corrected network and DNS behavior. Deployment-specific values are omitted.
* The UI believed `X-Forwarded-For` from any client, so the login rate limit
  could be bypassed and logged IPs forged. Only `OVPN_UI_TRUSTED_PROXIES`
  (default `127.0.0.1`) is trusted now.
* `openvpn.log` only rotated when OpenVPN restarted; it now rotates while it
  runs, and the Docker logs of both containers are capped.
* An expired client can be renewed from its page; creating it again explains
  that instead of failing with "already exists".

### Changed
* The UI reads the client list from the status file (`status ... 5`,
  `status-version 3`) instead of polling `status 3`, which OpenVPN logged every
  5 s (~17 000 lines a day). Rates use the file's own timestamp.
* Firewall rules live in the chains `OVPN-NAT`, `OVPN-INPUT`, `OVPN-FORWARD`
  (via `DOCKER-USER` when present) and `OVPN-ACCEPT`, rebuilt on every start.
* `tun-mtu 1400` / `mssfix 1300` removed: the OpenVPN 2.7 defaults size
  packets to the path and the server no longer disagrees with its clients.
* New settings `OVPN_UI_BIND`, `OVPN_UI_TRUSTED_PROXIES`, `GUEST_BLOCK`.
* Removed `docker-compose-no-ui.yml` and `build-image.sh` (use
  `docker compose build`).

## 1.1.0 - 2026-09-12

### Changed
* **The protocol of client profiles is no longer configured separately.** It
  follows `proto` in `server.conf`, because a port forward can remap a port but
  can never turn UDP into TCP, so there was nothing to gain from setting it in
  two places and a connection to lose from setting it in one. `OVPN_PUBLIC_PROTO`
  is gone, the Settings page shows the protocol rather than offering a choice,
  and saving `server.conf` with a different `proto` rewrites every profile.
* `OVPN_PUBLIC_PORT` defaults to the port from `server.conf` instead of 1195.
  Set it only when a router or relay forwards a different public port, which is
  the one case where the two may legitimately differ.
* The dashboard warns when the profile's port or protocol disagrees with the
  listening one, and the Server page shows both addresses side by side.
* `server.conf` listens on 1197/udp, which is the forwarded port here, with
  `explicit-exit-notify` enabled and the TCP-only `tcp-nodelay` commented out.

### Fixed
* The guest-isolation rules guarded a network that does not exist here:
  `HOME_SUB` still named `192.168.88.0/24` and `server.conf` pushed a route for
  `203.0.113.0/24`, one digit away from the server's own LAN. Both now name
  `192.0.2.0/24`.

## 1.0.2 - 2026-09-12

### Fixed
* The sign-in screen sat against the left edge of the window instead of being
  centred: the login view is the only child of the flex app shell, so it
  shrank to the width of its card. It now fills the shell, and the card fits
  viewports narrower than 400 px instead of overflowing them.

### Changed
* Both containers now run with `network_mode: host`. OpenVPN binds the `port`
  from `server.conf` directly on the host and sees the real client addresses;
  the web UI is served on host port 8080 and reaches the management interface
  on the host's `127.0.0.1:2080`. Nothing is published any more, so a changed
  `port` no longer has to be mirrored in a port mapping - a mismatch there
  silently swallowed every connection attempt before OpenVPN ever saw it.
* `sysctls: {net.ipv4.ip_forward: 1}` removed: the kernel rejects per-container
  network sysctls in host network mode ("sysctl ... not allowed in host network
  namespace"). IPv4 forwarding now has to be enabled on the host, which the
  Docker daemon normally does; the entrypoint says exactly that when it is off.
* The entrypoint documents that its iptables rules - MASQUERADE, the guest
  `DROP`s and the `FORWARD` policy under `OVPN_STRICT_FORWARD=1` - apply to the
  host firewall in this mode. `OVPN_STRICT_FORWARD=0` leaves the policy alone.
* `docker-compose-no-ui.yml` switched the same way.

## 1.0.1 - 2026-09-12

### Fixed
* Traffic statistics were counted twice for clients that were already
  connected when the UI (re)started: the collector now reopens the existing
  session row and only adds the bytes transferred since it was last seen.
* Deleting an *expired* client removed its profile but left the certificate
  in `pki/issued`, so the client stayed in the list forever. Delete is now
  only offered for revoked clients (revoke the expired certificate first).
* The "All" range built its time series from 1970, sending tens of thousands
  of empty points to the browser; it now starts at the first recorded traffic.
* The live status stream was not reopened after a session expiry and a new
  login, so the dashboard stopped updating until the page was reloaded.
* The Server page rebuilt the configuration editor, log viewer and audit log
  whenever the management connection changed state, discarding unsaved edits
  and accumulating refresh timers.
* Sign-out is completed even when the logout request fails; a non-numeric
  `OVPN_PUBLIC_PORT` no longer crashes the UI at startup.
* `mkovpn.sh`, `oath-sec-gen.sh` and `oath-sec-rm.sh` used the client name as
  an unescaped regular expression, so a name containing a dot could match
  another client's 2FA secret.
* Chart axes no longer repeat the same label on all-zero data.

### Internal
* Traffic queries are fully parameterised; unused helper removed.
* New tests: API end-to-end against a throwaway openssl PKI, collector
  restart behaviour (`cd ui && python -m pytest tests`).

## 1.0.0 - 2026-09-05

### Server image
* OpenVPN 2.7.7 and easy-rsa 3.2.6 compiled from the upstream release tarballs
  (signatures verified, SHA-256 pinned in the Dockerfile) on Alpine 3.24.1;
  DCO support compiled in.
* Runs unprivileged: `cap_add: [NET_ADMIN]`, `/dev/net/tun` device and the
  `net.ipv4.ip_forward` sysctl replace `privileged: true`.
* Entrypoint rewritten: PKI init without DH generation (`dh none`), EC
  certificates, generated management password, CRL auto-renewal, idempotent
  iptables rules (`-C` before `-A`), egress interface auto-detection, strict
  forwarding policy, log rotation, and a supervisor loop that restarts OpenVPN
  when the UI asks for it (no Docker socket needed).
* Health check based on the process and the status file.

### server.conf (from the user's configuration)
* `dh none`, `tls-ciphersuites`/`tls-cipher` pinned, `tls-cert-profile
  preferred`, CHACHA20-POLY1305 added to `data-ciphers`, `persist-key`
  removed (deprecated), `ifconfig-pool-persist` removed (ignored with
  `duplicate-cn`), `log-append` instead of `log`, status interval 10 s,
  `push "block-outside-dns"`, password-protected management interface,
  2FA block ready to enable.

### Client profiles
* `config/client.conf` fixed for TCP servers and non-Linux clients:
  `explicit-exit-notify` (UDP only), `user/group nobody` (Linux only),
  `key-direction` and `<tls-auth>` (server uses `tls-crypt`), deprecated
  `cipher`/`tls-client`/`tls-cipher` removed; `data-ciphers` and
  `verify-x509-name <server CN>` added.

### Scripts (`bin/`)
* All scripts take paths from `OPENVPN_DIR`/`EASYRSA_DIR` instead of parsing
  `../openvpn-ui/conf/app.conf`; certificates get `--req-cn=<name>`
  explicitly (easy-rsa 3.2 otherwise applies the `EASYRSA_REQ_CN` from vars
  to every certificate).
* `genclient.sh` no longer appends `/name=/LocalIP=/2FAName=` to
  `pki/index.txt`; static IPs go to `staticclients/`, 2FA to
  `clients/oath.secrets`.
* `revoke.sh` also revokes a pending renewed certificate (easy-rsa leaves it
  valid otherwise) and regenerates a world-readable CRL.
* `rmcert.sh` no longer deletes lines from `pki/index.txt` (that made revoked
  certificates valid again) and refuses to remove a valid certificate.
* New `renew.sh` (easy-rsa `renew` + profile) and `mkovpn.sh`.
* `oath.sh` (2FA verify) fixed: an unknown user or empty secret no longer
  yields a computable one-time code (fail closed), the username must match
  the certificate CN, TOTP is verified with `oathtool -w 1`, codes cannot be
  replayed, malformed input is rejected and the log file is writable by the
  unprivileged OpenVPN user.
* `oath-sec-gen.sh` replaces existing entries instead of appending
  duplicates; new `oath-sec-rm.sh`.

### Web UI (new, `ui/`)
* Replaces d3vilh/openvpn-ui. FastAPI + SQLite, no external JS.
* Live status via the management interface (5 s polling, SSE to the browser),
  per-client and global traffic statistics with minute/hour/day roll-ups,
  session history, audit log.
* Client lifecycle: create (validity, static IP, passphrase, note, 2FA),
  download, renew, revoke (with reason), revoke previous, delete, disconnect.
* TOTP enrolment with QR code, 2FA enforcement switch.
* Config editors with backup, restart, log viewer, PKI status and CRL
  regeneration, public-address setting that rewrites `client.conf`.
* Security: scrypt password hashes, HttpOnly/SameSite=Strict cookies, CSRF
  header and Origin checks, login back-off, CSP and other security headers,
  container with `cap_drop: ALL`, read-only root filesystem, no Docker socket.

### Removed
* `openssl-easyrsa.cnf` (easy-rsa 3.2 ships its own), `config/old-server.conf`,
  `checkpsw.sh` placeholder, the `openvpn-ui` dependency on `docker.sock`.
