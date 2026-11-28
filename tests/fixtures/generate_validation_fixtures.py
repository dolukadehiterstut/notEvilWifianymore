#!/usr/bin/env python3
"""Regenerate the deterministic Phase 3C validation fixtures.

This writes two realistic-shaped offline captures (a benign office and an
interleaved two-adapter field capture), a matching baseline, and the validation
suite manifest. Golden alert JSONL files are intentionally left for the C++
tests to generate with NEWA_UPDATE_VALIDATION_GOLDEN=1 so alert IDs remain an
exact match for the current detector output.
"""

import json
import struct
from pathlib import Path

import generate_fixture as base

FIXTURE_DIR = Path(__file__).resolve().parent
BASE_US = 2_000_000

MASK = (1 << 64) - 1
OFFSET = 14695981039346656037
PRIME = 1099511628211

STAFF = {
    "bssid": "aa:bb:cc:dd:ee:ff",
    "ssid": "Corp-Staff",
    "rssi": -55,
}
GUEST = {
    "bssid": "aa:bb:cc:dd:ee:01",
    "ssid": "Corp-Guest",
    "rssi": -58,
}
ROGUE = "de:ad:be:ef:00:01"
CLIENT = "66:77:88:99:aa:bb"


def hash_byte(value, byte):
    return ((value ^ byte) * PRIME) & MASK


def hash_u16(value, number):
    return hash_byte(hash_byte(value, number & 0xFF), (number >> 8) & 0xFF)


def hash_terminated_string(value, text):
    for byte in text.encode():
        value = hash_byte(value, byte)
    return hash_byte(value, 0xFF)


def fingerprint():
    value = OFFSET
    for group in ([0, 1, 3, 48], [0x82, 0x84, 0x8B]):
        value = hash_byte(value, len(group))
        for byte in group:
            value = hash_byte(value, byte)
    # HT, VHT and HE capability arrays are fixed length and have no length byte.
    for fixed_length in (2, 4, 6):
        for _ in range(fixed_length):
            value = hash_byte(value, 0)
    value = hash_byte(value, 0)  # no vendor OUIs
    value = hash_u16(value, 100)  # beacon interval
    value = hash_u16(value, 0x0411)  # capabilities
    value = hash_byte(value, 1)  # DS channel
    value = hash_terminated_string(value, "")  # mobility domain
    return hash_byte(value, 0)  # no RM, BSS load or channel switch flags


def access_point(ap, beacons):
    return {
        "beacons": beacons,
        "bssid": ap["bssid"],
        "channels": [1],
        "clock": {"intercept_us": 0.0, "samples": 0, "slope_us_per_second": 0.0},
        "features": {
            "beacon_interval": 100,
            "bss_load_present": False,
            "capabilities": 0x0411,
            "channel_switch_present": False,
            "ds_channel": 1,
            "he_capabilities": [0, 0, 0, 0, 0, 0],
            "ht_capabilities": [0, 0],
            "ie_ids": [0, 1, 3, 48],
            "mobility_domain": "",
            "rates": [130, 132, 139],
            "rm_enabled": False,
            "vendor_ouis": [],
            "vht_capabilities": [0, 0, 0, 0],
        },
        "fingerprint": fingerprint(),
        "frequencies_mhz": [2412],
        "hidden": False,
        "mobility_domain": "",
        "pmf_capable": False,
        "pmf_required": False,
        "rssi_max": ap["rssi"],
        "rssi_min": ap["rssi"],
        "security": "WPA2",
        "ssid": ap["ssid"],
        "vendor_ouis": [],
    }


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def write_pcap(path, frames):
    with path.open("wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
        for timestamp_us, packet in frames:
            seconds, micros = divmod(timestamp_us, 1_000_000)
            output.write(struct.pack("<IIII", seconds, micros, len(packet), len(packet)))
            output.write(packet)


def office_frames():
    frames = []
    sequences = {STAFF["bssid"]: 100, GUEST["bssid"]: 200}
    for index in range(12):
        ap = STAFF if index % 2 == 0 else GUEST
        timestamp_us = BASE_US + index * 500_000
        sequences[ap["bssid"]] += 1
        sequence = sequences[ap["bssid"]]
        frames.append(
            (
                timestamp_us,
                base.beacon(ap["bssid"], ap["ssid"], sequence, 2412, ap["rssi"],
                            timestamp_us, akm=2),
            )
        )
        frames.append(
            (
                timestamp_us + 100_000,
                base.probe_response(ap["bssid"], ap["ssid"], sequence, 2412,
                                    ap["rssi"], timestamp_us + 100_000),
            )
        )
    return frames


def field_events():
    # Events are merged by timestamp before sequence numbers are assigned, so
    # the same logical AP has one monotonic counter across both adapters.
    events = []
    for index in range(4):
        events.append((index * 1_000_000, "office-west", "beacon", STAFF))
        events.append((250_000 + index * 1_000_000, "office-east", "beacon", GUEST))
    events.append((500_000, "office-west", "probe-response", STAFF))
    events.append((750_000, "office-east", "probe-response", GUEST))

    for index in range(8):
        events.append(
            (3_000_000 + index * 50_000,
             "office-east" if index % 2 == 0 else "office-west",
             "deauth", STAFF)
        )
    events.append((3_400_000, "office-east", "broadcast-deauth", None))
    events.append((3_600_000, "office-east", "rogue-beacon", None))
    events.sort(key=lambda item: item[0])

    sequences = {STAFF["bssid"]: 400, GUEST["bssid"]: 500, ROGUE: 700}
    captures = {"office-west": [], "office-east": []}
    for relative_us, adapter, kind, ap in events:
        timestamp_us = BASE_US + relative_us
        if kind == "beacon":
            sequences[ap["bssid"]] += 1
            packet = base.beacon(ap["bssid"], ap["ssid"], sequences[ap["bssid"]],
                                 2412, ap["rssi"], timestamp_us, akm=2)
        elif kind == "probe-response":
            sequences[ap["bssid"]] += 1
            packet = base.probe_response(ap["bssid"], ap["ssid"],
                                         sequences[ap["bssid"]], 2412,
                                         ap["rssi"], timestamp_us)
        elif kind == "deauth":
            index = (relative_us - 3_000_000) // 50_000
            packet = base.deauth(STAFF["bssid"], CLIENT, STAFF["bssid"], 7,
                                 900 + index, 2412, -55, timestamp_us)
        elif kind == "broadcast-deauth":
            packet = base.deauth(ROGUE, "ff:ff:ff:ff:ff:ff", ROGUE, 1,
                                 920, 2412, -35, timestamp_us)
        else:
            sequences[ROGUE] += 1
            packet = base.beacon(ROGUE, STAFF["ssid"], sequences[ROGUE],
                                 2412, -35, timestamp_us, akm=2)
        captures[adapter].append((timestamp_us, packet))
    return captures


def validation_suite():
    all_rules = [
        "ET-001", "ET-002", "ET-003", "ET-004", "ET-005", "ET-006", "ET-007",
        "ET-008", "DA-001", "DA-002", "DA-003", "DA-004", "DA-005",
    ]
    field_rules = [
        "ET-001", "ET-007", "DA-001", "DA-002", "DA-003", "DA-004", "DA-005",
    ]
    return {
        "validation_suite_schema": "1",
        "client_salt": "newa-validation-fixtures",
        "cases": [
            {
                "name": "benign-office",
                "baseline": "office-baseline.json",
                "captures": [{"path": "benign-office.pcap", "interface": "office-main"}],
                "expect": {"max_alerts": 0},
                "expected_alerts": "benign-office-alerts.jsonl",
            },
            {
                "name": "multi-adapter-field",
                "baseline": "office-baseline.json",
                "captures": [
                    {"path": "multi-adapter-west.pcap", "interface": "office-west"},
                    {"path": "multi-adapter-east.pcap", "interface": "office-east"},
                ],
                "expect": {
                    "max_alerts": 20,
                    "rules": {rule: {"min": 1} for rule in field_rules},
                },
                "expected_alerts": "multi-adapter-field-alerts.jsonl",
            },
            {
                "name": "attack-regression",
                "baseline": "baseline.json",
                "captures": [{"path": "sample.pcap", "interface": "lab-radio"}],
                "expect": {
                    "max_alerts": 30,
                    "rules": {rule: {"min": 1} for rule in all_rules},
                },
                "expected_alerts": "attack-regression-alerts.jsonl",
            },
        ],
    }


def main():
    office = office_frames()
    write_pcap(FIXTURE_DIR / "benign-office.pcap", office)
    write_json(
        FIXTURE_DIR / "office-baseline.json",
        {
            "access_points": [
                access_point(STAFF, 6),
                access_point(GUEST, 6),
            ],
            "generated_at": "2026-01-01T00:00:00.000Z",
            "schema_version": "1.0",
        },
    )

    field = field_events()
    write_pcap(FIXTURE_DIR / "multi-adapter-west.pcap", field["office-west"])
    write_pcap(FIXTURE_DIR / "multi-adapter-east.pcap", field["office-east"])
    write_json(FIXTURE_DIR / "validation-suite.json", validation_suite())

    # Golden alert files are deliberately generated by the C++ test suite.
    for name in ("benign-office", "multi-adapter-field", "attack-regression"):
        (FIXTURE_DIR / f"{name}-alerts.jsonl").write_text("", encoding="utf-8")

    print(
        f"wrote validation fixtures: {len(office)} office frames, "
        f"{len(field['office-west'])} west frames, "
        f"{len(field['office-east'])} east frames"
    )


if __name__ == "__main__":
    main()
