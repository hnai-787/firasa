"""Byte fixtures are offline ordinary advertisement parser tests, not transmitted frames."""

import struct
import pytest
from firasa.capture import load_bytes, InputError, MAX_BYTES

# Minimal ordinary open AP advertisement. No client identifiers or payloads.
BEACON = bytes.fromhex("80000000ffffffffffff020000000001020000000001000000000000000000006400010000034c4142030106")


def pcap(packet=BEACON, link=105, endian="<"):
    magic = 0xA1B2C3D4
    return (
        struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, link)
        + struct.pack(endian + "IIII", 1760000000, 123456, len(packet), len(packet))
        + packet
    )


def block(kind, b):
    b += b"\0" * (-len(b) % 4)
    return struct.pack("<II", kind, len(b) + 12) + b + struct.pack("<I", len(b) + 12)


def pcapng(packet=BEACON):
    return (
        block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        + block(1, struct.pack("<HHI", 105, 0, 65535))
        + block(6, struct.pack("<IIIII", 0, 0, 1234567, len(packet), len(packet)) + packet)
    )


@pytest.mark.parametrize("data", [pcap(), pcap(endian=">"), pcapng(), pcap(b"\x00\x00\x08\x00\x00\x00\x00\x00" + BEACON, 127)])
def test_formats(data):
    c = load_bytes(data, "x.pcap")
    assert c["stats"]["observations"] == 1
    c = c["observations"][0]
    assert c["ssid"] == "LAB" and c["channel"] == 6 and c["security"] == "open" and c["pmf"] == "disabled"


def test_privacy_ignores_data():
    data = pcap(bytes.fromhex("0800") + b"SECRET CLIENT PAYLOAD" * 5)
    r = load_bytes(data, "x.pcap")
    assert r["stats"]["ignored"] == 1
    assert "SECRET" not in str(r)


def test_malformed():
    with pytest.raises(InputError):
        load_bytes(pcap()[:-1], "x.pcap")
    with pytest.raises(InputError):
        load_bytes(pcapng()[:-1], "x.pcapng")
    with pytest.raises(InputError):
        load_bytes(b"garbage", "x.pcap")


def test_truncated_element():
    r = load_bytes(pcap(BEACON[:-1]), "x.pcap")
    assert r["stats"]["errors"] == 1 and not r["observations"]


def test_unsupported_link():
    with pytest.raises(InputError):
        load_bytes(pcap(link=1), "x.pcap")


def test_limit():
    with pytest.raises(InputError):
        load_bytes(b"0" * (MAX_BYTES + 1), "x.pcap")


def test_rsn_parser():
    from firasa.capture import rsn

    assert rsn(bytes.fromhex("0100000fac040100000fac040100000fac08c000")) == ("RSN:000fac04:000fac04:000fac08", "required")
