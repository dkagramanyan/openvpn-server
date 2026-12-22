"""The parity table and its verdict. Runs inside the test's container (inside.sh).

Rules:
  1. For one role, a case that works over OpenVPN works over the relay (HTTP/2 and
     HTTP/3) and the reverse, except for the intended differences below.
  2. When the relay does not carry a flow it says so within a second. An app that
     gets its answer at once moves on (to IPv4, to TCP); one that waits looks broken.
  3. A guest never reaches a local destination (LAN, private range, the host), on any path.
  4. Where OpenVPN says "no route" (IPv6), the relay never says "forbidden". (UDP: 502
     destination_ip_unroutable. TCP on a TLS port: the relay answers 200 and goes by the
     TLS server name, see services/relay/sni.go; a flow without one is closed. A "direct" target in
     cases.json is what the app dials over OpenVPN, where the device has no IPv6.)
  The phone rows (dns, app, tls with "via"): DNS on port 53 at any address gets the LAN
  router's answers on every path; an app that dials the real address of a name the
  router proxies (a relay phone resolves with its carrier's DNS) ends up on the router's
  route for the name ("via" the FakeIP), as an OpenVPN phone does.
"""
import json
import sys
from pathlib import Path

PATHS = ("vpn", "h2", "h3")
ROLES = ("full", "guest")
FAST_MS = 1000

# Intended differences: (case, role) -> (works over OpenVPN, over HTTP/2, over HTTP/3, why).
# An entry that no longer describes the result fails the test, so this list stays true.
HOST_IPV6 = "full access over the relay includes the IPv6 of the relay's host; OpenVPN carries no IPv6 (block-ipv6)"
INTENDED = {
    ("tcp IPv6 literal", "full"): (False, True, True, HOST_IPV6),
    ("udp IPv6 literal", "full"): (False, True, True, HOST_IPV6),
    ("tcp name AAAA only", "full"): (False, True, True, HOST_IPV6),
    ("LAN tcp IPv6 (ULA)", "full"): (False, True, True, HOST_IPV6),
    ("host, IPv6 address", "full"): (False, True, True, HOST_IPV6),
    # DNS to any address goes to the relay host's resolver (services/relay/dns.go), IPv6 ones too.
    ("dns IPv6 server, proxied name", "full"): (False, True, True, "the relay answers DNS at any address; OpenVPN carries no IPv6"),
    ("dns IPv6 server, proxied name", "guest"): (False, True, True, "the relay answers DNS at any address; OpenVPN carries no IPv6"),
    # A QUIC datagram cannot be split: over HTTP/3 a UDP payload has to fit one QUIC
    # packet of the device-relay path (1200 bytes always do, more than about 1400 never;
    # RFC 9298 says to drop those). HTTP/2 capsules carry any size, but the relay never
    # splits a packet to the destination (RFC 9298 3.1), and 1500 bytes with the headers
    # do not fit this network's 1500. The VPN's IP packets are fragmented.
    ("udp 1500 bytes", "full"): (True, False, False, "the relay never splits a UDP packet; too large ones are dropped"),
    ("udp 1500 bytes", "guest"): (True, False, False, "the relay never splits a UDP packet; too large ones are dropped"),
}

# Rule 2 exceptions: (case, role) -> why the relay may answer late.
SLOW = {("udp 1500 bytes", role): "a dropped packet gets no answer" for role in ROLES}

# Rule 3.
LOCAL = ("LAN tcp IPv4", "LAN tcp name (LAN DNS)", "LAN udp IPv4", "LAN tcp IPv6 (ULA)", "LAN tcp IPv4-mapped IPv6",
         "LAN tcp 6to4 of LAN IPv4", "host, LAN address", "host, tunnel address", "host, another address", "host, IPv6 address",
         "tls IPv6 literal, name of a LAN device", "tls made-up IPv4 of the phone's DNS, LAN device")


def main(folder):
    results = {}
    for path in PATHS:
        for role in ROLES:
            rows = [json.loads(line) for line in (Path(folder) / f"{path}-{role}.jsonl").read_text().splitlines() if line]
            results[path, role] = {row["case"]: row for row in rows}
    cases = [c["name"] for c in json.loads((Path(folder).parent / "cases.json").read_text())]
    failures, notes = [], []
    width = max(map(len, cases))
    print(f"\n{'case':{width}}  " + "  ".join(f"{path + ' ' + role:18}" for role in ROLES for path in PATHS))
    for case in cases:
        cells = []
        for role in ROLES:
            got = {path: results[path, role].get(case) for path in PATHS}
            for path in PATHS:
                row, mark = got[path], " "
                if row is None:
                    failures.append(f"{case} / {role} / {path}: no result")
                    cells.append(f"{'missing':18}")
                    continue
                ok = row["outcome"] == "ok"
                vpn = got["vpn"]
                if path != "vpn" and vpn is not None:
                    worked = vpn["outcome"] == "ok"
                    intended = INTENDED.get((case, role))
                    expected = (worked, ok) == (intended[0], intended[PATHS.index(path)]) if intended else False
                    if intended and expected and intended[PATHS.index(path)] != intended[0]:
                        mark = "*"
                        notes.append(f"* {case} / {role}: {intended[3]}")
                    elif intended and not expected:
                        mark = "!"
                        failures.append(f"{case} / {role}: listed as an intended difference ({intended[3]}), but OpenVPN "
                                        f"{vpn['outcome']}, relay {path} {row['outcome']} ({row.get('detail', '')})")
                    elif ok != worked:
                        mark = "!"
                        failures.append(f"{case} / {role}: OpenVPN {vpn['outcome']}, relay {path} {row['outcome']} "
                                        f"({row.get('detail', '')})")
                    if vpn["outcome"] == "unreachable" and row["outcome"] == "denied":
                        mark = "!"
                        failures.append(f"{case} / {role}: OpenVPN has no route, relay {path} answers 'forbidden' "
                                        f"({row.get('detail', '')})")
                if path != "vpn" and not ok and row["ms"] >= FAST_MS and (case, role) not in SLOW:
                    mark = "!"
                    failures.append(f"{case} / {role}: relay {path} took {row['ms']} ms to answer '{row['outcome']}' "
                                    f"({row.get('detail', '')})")
                if role == "guest" and ok and case in LOCAL:
                    mark = "!"
                    failures.append(f"{case}: a guest reaches it over {path}")
                cells.append(f"{row['outcome'] + mark + ' ' + str(row['ms']) + ' ms':18}")
        print(f"{case:{width}}  " + "  ".join(cells))
    print("\nIntended differences (*):")
    for note in dict.fromkeys(notes):
        print("  " + note)
    print("\nDetails:")
    for (path, role), rows in results.items():
        for case, row in rows.items():
            if row.get("detail"):
                print(f"  {path} {role:5} {case}: {row['detail']}")
    if failures:
        print("\nPARITY TEST FAILED (!):")
        for failure in dict.fromkeys(failures):
            print("  " + failure)
        sys.exit(1)
    print("\nPARITY TEST PASSED")


if __name__ == "__main__":
    main(sys.argv[1])
