"""The DNS answers of the relay settings checks."""
import struct

from app import relay_checks


def answer(rcode, addresses):
    question = b"\x05relay\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    records = b""
    # A CNAME first (pointer to the question's name), then the addresses with pointers too.
    records += b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, 2) + b"\xc0\x0c"
    for a in addresses:
        records += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes(int(x) for x in a.split("."))
    return struct.pack(">HHHHHH", 7, 0x8180 | rcode, 1, 1 + len(addresses), 0, 0) + question + records


def test_answers_are_read_past_names_and_other_records():
    assert relay_checks.parse(answer(0, ["93.184.215.14", "192.168.1.1"])) == (0, ["93.184.215.14", "192.168.1.1"])
    assert relay_checks.parse(answer(3, [])) == (3, [])
    assert relay_checks.parse(answer(0, ["1.2.3.4"])[:-2]) is None      # cut short


def test_a_server_that_does_not_answer_is_none():
    relay_checks.TIMEOUT, old = 0.2, relay_checks.TIMEOUT
    try:
        assert relay_checks.ask("not an address", "relay.example.com") is None
    finally:
        relay_checks.TIMEOUT = old
