"""The mobile-path table and its verdict (tests/parity/mobile.sh). Runs inside the
test's container.

Rule: a visit that completes over OpenVPN completes over the relay (HTTP/2 and
HTTP/3), in at most five times OpenVPN's time, on every path profile, except for
the intended differences below. A failing cell is followed by what the relay's
log says about the visit's flows and connections.
"""
import json
import re
import sys
from pathlib import Path

PATHS = ("vpn", "h2", "h3")
ROLES = ("full", "guest")
SLOWER, FLOOR_MS = 5, 3000  # the relay may take five times OpenVPN's time; below 3 s nothing is slow

# (profile, path) -> why a failure there is not the relay's.
INTENDED = {
    ("udp-blocked", "h3"): "UDP to the relay does not pass: a phone uses HTTP/2 there",
    ("udp-after30", "h3"): "the operator drops the relay's UDP after 30 packets: only HTTP/2 passes",
    ("udp-police", "h3"): "the operator lets 40 UDP packets a second through to the relay: HTTP/3 is that slow",
}


def relay_log(folder):
    flows, conns = [], {}
    log = Path(folder) / "relay.log"
    for line in log.read_text(errors="replace").splitlines() if log.exists() else []:
        found = re.search(r"relay (conn )?(\{.*\})\s*$", line)
        if not found:
            continue
        try:
            row = json.loads(found.group(2))
        except ValueError:
            continue
        if found.group(1):
            conns.setdefault(row.get("conn"), []).append(row)
        else:
            flows.append(row)
    return flows, conns


def began(flow, visit):
    """The flow started during the visit (a line's ts is the flow's end)."""
    return visit["start"] - 1 <= flow["ts"] - flow.get("duration_ms", 0) / 1000 <= visit["end"] + 1


def diagnose(flows, conns, client, transport, host, visit):
    """What the relay logged for one visit: its flows to the site and their connections."""
    mine = [f for f in flows if f.get("client") == client and f.get("transport") == transport
            and f.get("target", "").startswith(host + ".") and began(f, visit)]
    if not mine:
        failed = [rows[-1] for rows in conns.values() if rows[-1]["event"] == "failed" and rows[-1]["transport"] == transport
                  and visit["start"] - 1 <= rows[-1]["ts"] <= visit["end"] + 12]
        reasons = sorted({f"{row.get('close')}" + (f" code {row['code']}" if "code" in row else "") for row in failed})
        return ["      relay log: no flow to the site in this visit; "
                + (f"{len(failed)} connection attempts failed their handshake ({', '.join(reasons)}), both roles' together"
                   if failed else "no connection attempt reached the relay")]
    by = {}
    for f in mine:
        key = f"{f.get('closed_by', '?')}/{f.get('close', '?')}"
        by[key] = by.get(key, 0) + 1
    down, sent = sum(f.get("bytes_down", 0) for f in mine), sum(f.get("down_sent", 0) for f in mine)
    lines = [f"      relay log: {len(mine)} flows, ended by " + ", ".join(f"{k} x{n}" for k, n in sorted(by.items()))
             + f"; read from the site {down}, passed to the phone {sent}"
             + f"; longest wait writing to the phone {max(f.get('down_wait_ms', 0) for f in mine)} ms"
             + f", to the site {max(f.get('up_wait_ms', 0) for f in mine)} ms"
             + f"; no answer from the site on {sum('first_byte_ms' not in f for f in mine)}"]
    stuck = [f for f in mine if f.get("bytes_down", 0) > f.get("down_sent", 0) or f.get("down_wait_ms", 0) > 1000]
    for f in stuck[:3]:
        lines.append(f"        flow {f['id']}: bytes_down {f.get('bytes_down')} down_sent {f.get('down_sent', 0)} "
                     f"down_wait_ms {f.get('down_wait_ms', 0)} down_last_ms {f.get('down_last_ms')} of {f.get('duration_ms')} "
                     f"closed_by {f.get('closed_by')}/{f.get('close')}")
    for conn in sorted({f.get("conn") for f in mine if f.get("conn")}):
        for row in conns.get(conn, []):
            if row["event"] in ("close", "failed", "path", "stalled") or (row["event"] == "progress" and row is conns[conn][-1]):
                keys = ("close", "code", "was", "remote", "duration_ms", "flows", "open", "rtt_ms", "min_rtt_ms", "sent", "lost",
                        "lost_pct", "sent_large", "lost_large", "mtu", "mtu_changes", "mss", "congestion", "pto", "stall_ms",
                        "stalled", "paths")
                lines.append(f"        conn {conn} {row['event']}: " + " ".join(f"{k}={row[k]}" for k in keys if k in row))
    return lines


def path_numbers(flows, conns, client, host, visit):
    """The last line of the QUIC connection that carried a visit."""
    ids = {f.get("conn") for f in flows if f.get("client") == client and f.get("transport") == "http3"
           and f.get("target", "").startswith(host + ".") and began(f, visit)}
    rows = [conns[i][-1] for i in sorted(ids, key=str) if i in conns]
    return "; ".join(" ".join(f"{k}={row[k]}" for k in ("mtu", "mtu_changes", "sent", "lost", "lost_pct", "sent_large", "lost_large", "pto", "stall_ms", "rtt_ms")
                               if k in row)
                     for row in rows) or "no line"


def main(folder):
    folder = Path(folder)
    results = {}
    for file in sorted(folder.glob("*.jsonl")):
        profile, site, path, role = file.stem.split("+")
        results[profile, site, role, path] = [json.loads(line) for line in file.read_text().splitlines() if line.startswith("{")]
    flows, conns = relay_log(folder)
    order = list(dict.fromkeys((p, s) for p, s, _, _ in results))
    order.sort(key=lambda key: (file_order(folder, key), key))
    failures, notes, details, sizes = [], [], [], []
    print(f"\n{'path profile, site, role':34}  " + "  ".join(f"{path:30}" for path in PATHS))
    for profile, site in order:
        for role in ROLES:
            visits = {path: results.get((profile, site, role, path), []) for path in PATHS}
            if not any(visits.values()):
                continue  # a profile run for one role
            for number in (1, 2):
                cells = []
                vpn = next((v for v in visits["vpn"] if v["visit"] == number), None)
                for path in PATHS:
                    v = next((v for v in visits[path] if v["visit"] == number), None)
                    if v is None:
                        cells.append(f"{'-':30}")
                        if (profile, path) not in INTENDED and number == 1:
                            failures.append(f"{profile} / {site} / {role} / {path} visit {number}: no result")
                        continue
                    mark = " "
                    text = f"{'ok' if v['ok'] else 'FAILED'} {v['total_ms'] / 1000:.1f}s first {v['ttfb_ms'] / 1000:.2f}s"
                    if not v["ok"]:
                        text = f"FAILED {'page' if v.get('page') else 'no page'} {v.get('objects', 0)}/30 obj"
                    if v["resumed"]:
                        text += f" r{v['resumed']}"
                    if v["retries"]:
                        text += f" again{v['retries']}"
                    if path != "vpn" and vpn is not None:
                        slow = v["ok"] and vpn["ok"] and v["total_ms"] > max(SLOWER * vpn["total_ms"], FLOOR_MS)
                        broken = vpn["ok"] and not v["ok"]
                        if (broken or slow) and (profile, path) in INTENDED:
                            mark = "*"
                            notes.append(f"* {profile} / {path}: {INTENDED[profile, path]}")
                        elif broken or slow:
                            mark = "!"
                            what = "does not complete" if broken else f"takes {v['total_ms']} ms, OpenVPN {vpn['total_ms']} ms"
                            failures.append(f"{profile} / {site} / {role} / {path} visit {number}: {what}: {v.get('error', '')}")
                    if path == "h3" and v["ok"] and profile.startswith(("mtu", "mid", "shrink", "udp-")):
                        sizes.append(f"  {profile} / {role} / h3 visit {number}: "
                                     + path_numbers(flows, conns, {"full": "fiona", "guest": "gina"}[role], site, v))
                    if path != "vpn" and (mark == "!" or not v["ok"] or v["retries"]):
                        details.append(f"  {profile} / {site} / {role} / {path} visit {number}: {text} {v.get('error', '')}")
                        details += diagnose(flows, conns, {"full": "fiona", "guest": "gina"}[role],
                                            {"h2": "http2", "h3": "http3"}[path], site, v)
                    elif not v["ok"]:
                        details.append(f"  {profile} / {site} / {role} / vpn visit {number}: {text} {v.get('error', '')}")
                    cells.append(f"{text + mark:30}")
                print(f"{profile + ' ' + site + ' ' + role + ' #' + str(number):34}  " + "  ".join(cells))
    print("\nok/FAILED, the visit's time, the time to the page's first byte, rN: N of 6 TLS sessions resumed,"
          "\nagainN: N requests sent again on a new connection.")
    if notes:
        print("\nIntended differences (*):")
        for note in dict.fromkeys(notes):
            print("  " + note)
    if sizes:
        print("\nThe relay's QUIC connections on the small paths (packet size reached, packets lost, probe timeouts):")
        print("\n".join(sizes))
    if details:
        print("\nVisits that failed or needed a request again, with the relay's log for them:")
        print("\n".join(details))
    if failures:
        print("\nMOBILE PATH TEST FAILED (!):")
        for failure in dict.fromkeys(failures):
            print("  " + failure)
        sys.exit(1)
    print("\nMOBILE PATH TEST PASSED")


def file_order(folder, key):
    """Profiles in the order they ran."""
    files = sorted(folder.glob(f"{key[0]}+{key[1]}+*.jsonl"), key=lambda f: f.stat().st_mtime)
    return files[0].stat().st_mtime if files else 0


if __name__ == "__main__":
    main(sys.argv[1])
