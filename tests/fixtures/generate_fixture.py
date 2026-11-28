#!/usr/bin/env python3
"""Regenerate the deterministic radiotap/802.11 regression capture.

The committed sample.pcap is a real pcap file (DLT_IEEE802_11_RADIO) that the
C++ golden tests replay through parse_frame() and Pipeline. Run this script only
when intentionally changing the fixture; it also rewrites frames.json.
"""

import json
import struct
from pathlib import Path

FIXTURE_DIR = Path(__file__).resolve().parent
PCAP_PATH = FIXTURE_DIR / "sample.pcap"
FRAMES_PATH = FIXTURE_DIR / "frames.json"

BASE_US = 1_000_000


def mac(text):
    return bytes(int(part, 16) for part in text.split(":"))


def ie(element_id, payload):
    if len(payload) > 255:
        raise ValueError("IE payload too long")
    return bytes([element_id, len(payload)]) + payload


def rsn(akm_type, capabilities):
    # 00:0f:ac is the RSN OUI; suite selectors are big-endian on the wire.
    return (
        struct.pack("<H", 1)
        + bytes.fromhex("000fac04")
        + struct.pack("<H", 1)
        + bytes.fromhex("000fac04")
        + struct.pack("<H", 1)
        + bytes.fromhex(f"000fac{akm_type:02x}")
        + struct.pack("<H", capabilities)
    )


def radiotap(frequency, rssi, tsft):
    present = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5) | (1 << 11) | (1 << 14)
    fields = struct.pack("<Q", tsft & 0xFFFFFFFFFFFFFFFF)
    fields += bytes([0x00])  # flags: no FCS appended
    fields += bytes([0x82])  # 1 Mbps
    fields += struct.pack("<HH", frequency, 0x00C0)
    fields += struct.pack("<b", rssi)
    fields += bytes([0x00])  # antenna
    fields += struct.pack("<H", 0)  # RX flags
    length = 8 + len(fields)
    return struct.pack("<BBHI", 0, 0, length, present) + fields


def beacon(bssid, ssid, sequence, frequency, rssi, tsft, akm=None,
           capabilities=0x0411, extra_ies=b""):
    channel = 1 if frequency == 2412 else 36
    ies = ie(0, ssid.encode())
    ies += ie(1, bytes([0x82, 0x84, 0x8B]))
    ies += ie(3, bytes([channel]))
    if akm is not None:
        ies += ie(48, rsn(akm, 0))
    ies += extra_ies
    header = (
        struct.pack("<BBH", 0x80, 0x00, 0)
        + mac("ff:ff:ff:ff:ff:ff")
        + mac(bssid)
        + mac(bssid)
        + struct.pack("<H", (sequence << 4) & 0xFFFF)
    )
    body = struct.pack("<QHH", tsft, 100, capabilities)
    return radiotap(frequency, rssi, tsft) + header + body + ies


def probe_response(bssid, ssid, sequence, frequency, rssi, tsft):
    channel = 1 if frequency == 2412 else 36
    ies = ie(0, ssid.encode())
    ies += ie(1, bytes([0x82, 0x84, 0x8B]))
    ies += ie(3, bytes([channel]))
    header = (
        struct.pack("<BBH", 0x50, 0x00, 0)
        + mac("ff:ff:ff:ff:ff:ff")
        + mac(bssid)
        + mac(bssid)
        + struct.pack("<H", (sequence << 4) & 0xFFFF)
    )
    body = struct.pack("<QHH", tsft, 100, 0x0411)
    return radiotap(frequency, rssi, tsft) + header + body + ies


def deauth(source, destination, bssid, reason, sequence, frequency, rssi, tsft):
    header = (
        struct.pack("<BBH", 0xC0, 0x00, 0)
        + mac(destination)
        + mac(source)
        + mac(bssid)
        + struct.pack("<H", (sequence << 4) & 0xFFFF)
    )
    body = struct.pack("<H", reason)
    return radiotap(frequency, rssi, tsft) + header + body


FRAMES = []


def add(relative_us, packet, kind, bssid, ssid, sequence, rssi, frequency, security,
        has_ies):
    FRAMES.append(
        {
            "index": len(FRAMES),
            "timestamp_us": BASE_US + relative_us,
            "packet": packet,
            "expected": {
                "index": len(FRAMES),
                "kind": kind,
                "bssid": bssid,
                "ssid": ssid,
                "sequence": sequence,
                "rssi_dbm": rssi,
                "frequency_mhz": frequency,
                "security": security,
                "has_ies": has_ies,
            },
        }
    )


LEGIT = "aa:bb:cc:dd:ee:ff"
CLIENT = "66:77:88:99:aa:bb"

# Normal baseline traffic.
add(0, beacon(LEGIT, "Home", 100, 2412, -60, 1_000_000, akm=2), "beacon",
    LEGIT, "Home", 100, -60, 2412, "WPA2", True)
add(100_000, beacon(LEGIT, "Home", 101, 2412, -60, 1_100_000, akm=2), "beacon",
    LEGIT, "Home", 101, -60, 2412, "WPA2", True)

# Evil twin: unknown protected BSSID, much stronger than the baseline AP.
add(200_000, beacon("11:22:33:44:55:66", "Home", 10, 2412, -30, 1_200_000, akm=2),
    "beacon", "11:22:33:44:55:66", "Home", 10, -30, 2412, "WPA2", True)

# Evil twin with a security downgrade (open network).
add(300_000, beacon("22:33:44:55:66:77", "Home", 11, 2412, -40, 1_300_000),
    "beacon", "22:33:44:55:66:77", "Home", 11, -40, 2412, "open", True)

# Learned BSSID moved to 5 GHz: unexpected channel and changed fingerprint.
add(400_000, beacon(LEGIT, "Home", 102, 5180, -65, 1_400_000, akm=2), "beacon",
    LEGIT, "Home", 102, -65, 5180, "WPA2", True)

# Learned BSSID with a new vendor IE: another fingerprint mismatch.
wps = bytes.fromhex("0050f204") + bytes.fromhex("100400021004")
add(500_000, beacon(LEGIT, "Home", 103, 2412, -60, 1_500_000, akm=2,
                    extra_ies=ie(221, wps)),
    "beacon", LEGIT, "Home", 103, -60, 2412, "WPA2", True)

# KARMA-style AP answering probes for six different SSIDs.
for i in range(6):
    add(600_000 + i * 100_000,
        probe_response("33:44:55:66:77:88", f"Karma-{i + 1}", i + 1, 2412, -50,
                       1_600_000 + i * 100_000),
        "probe-response", "33:44:55:66:77:88", f"Karma-{i + 1}", i + 1, -50, 2412,
        "open", True)

# Beacon flood: 40 unique BSSIDs and SSIDs at one instant.
for i in range(40):
    bssid = f"02:00:00:00:01:{i:02x}"
    add(1_200_000, beacon(bssid, f"Flood-{i:02d}", i + 1, 2412, -70,
                          2_200_000 + i),
        "beacon", bssid, f"Flood-{i:02d}", i + 1, -70, 2412, "open", True)

# Interleaved sequence counters on one BSSID (ET-005).
for i, sequence in enumerate([4000, 3000, 2000, 1000, 0]):
    add(1_300_000 + i * 100_000,
        beacon("44:55:66:77:88:99", "Lab", sequence, 2412, -55,
               2_300_000 + i * 100_000, akm=2),
        "beacon", "44:55:66:77:88:99", "Lab", sequence, -55, 2412, "WPA2", True)

# Broadcast deauth from a BSSID with no beacon history.
add(1_800_000, deauth("77:66:55:44:33:22", "ff:ff:ff:ff:ff:ff",
                      "77:66:55:44:33:22", 1, 600, 2412, -55, 2_800_000),
    "deauth", "77:66:55:44:33:22", "", 600, -55, 2412, "open", False)

# Targeted deauth burst from the legitimate BSSID, followed by a rogue AP.
for i in range(8):
    add(2_000_000 + i * 100_000,
        deauth(LEGIT, CLIENT, LEGIT, 7, 500 + i, 2412, -60,
               3_000_000 + i * 100_000),
        "deauth", LEGIT, "", 500 + i, -60, 2412, "open", False)

add(3_000_000, beacon("99:88:77:66:55:44", "Home", 20, 2412, -50, 4_000_000, akm=2),
    "beacon", "99:88:77:66:55:44", "Home", 20, -50, 2412, "WPA2", True)


def write_pcap():
    with PCAP_PATH.open("wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
        for frame in FRAMES:
            timestamp_us = frame["timestamp_us"]
            seconds, micros = divmod(timestamp_us, 1_000_000)
            packet = frame["packet"]
            output.write(struct.pack("<IIII", seconds, micros, len(packet), len(packet)))
            output.write(packet)


def write_frames_json():
    expected = [frame["expected"] for frame in FRAMES]
    FRAMES_PATH.write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    write_pcap()
    write_frames_json()
    print(f"wrote {PCAP_PATH} ({len(FRAMES)} frames) and {FRAMES_PATH}")
