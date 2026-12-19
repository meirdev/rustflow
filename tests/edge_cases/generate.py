"""Writes the edge-case captures and what a collector must make of them.

    python3 tests/edge_cases/generate.py

Captures of what the conformance cases cannot hold: they are about the
protocols, in classic pcap files a well-behaved capture tool wrote. These
are about the capture file itself, such as a pcapng timestamp no clock
gave. Each case becomes `fixtures/edge_cases/<name>.pcapng` and
`<name>.json` beside it, which says what the case is and lists the fields
its flows must have.

The pcapng writer follows the file format's specification
(draft-ietf-opsawg-pcapng) and imports nothing from rustflow; the frames
and the IPFIX messages are those of the conformance cases.
"""

import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "conformance"))

import ipfix
from wire import frame

OUT_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "edge_cases"

NS = 1_000_000_000
START = 1_700_000_000

IF_TSRESOL, IF_TSOFFSET = 9, 14
INT64_MAX = (1 << 63) - 1


@dataclass
class Case:
    name: str
    description: str
    blocks: list[bytes]
    # The fields each flow must have; the others are not compared.
    flows: list[dict]


def block(block_type: int, body: bytes) -> bytes:
    """Section 3.1: a block's length comes before and after its body, which
    is padded to 32 bits."""
    body += bytes(-len(body) % 4)
    length = struct.pack("<I", 12 + len(body))
    return struct.pack("<I", block_type) + length + body + length


def section_header() -> bytes:
    """Section 4.1: little-endian, version 1.0, of unknown length."""
    return block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))


def option(code: int, value: bytes = b"") -> bytes:
    """Section 3.5. Code 0 with no value ends the options."""
    return struct.pack("<HH", code, len(value)) + value + bytes(-len(value) % 4)


def interface(resolution: int | None = None, offset: int | None = None) -> bytes:
    """Section 4.2: an Ethernet interface. `resolution` is its if_tsresol,
    the unit of its timestamps as a negative power of 10, or of 2 with the
    top bit set; without it they are microseconds. `offset` is its
    if_tsoffset, the seconds to add to them."""
    options = b""
    if resolution is not None:
        options += option(IF_TSRESOL, bytes([resolution]))
    if offset is not None:
        options += option(IF_TSOFFSET, struct.pack("<q", offset))
    return block(1, struct.pack("<HHI", 1, 0, 0) + options + option(0))


def packet(interface_id: int, timestamp: int, octets: int) -> bytes:
    """Section 4.3: an IPFIX message captured on an interface, at a
    timestamp in the interface's unit. The message holds a template and one
    flow of it, of `octets` octets."""
    datagram, _ = ipfix.message(
        [
            ipfix.templates(ipfix.template(256, ipfix.V4)),
            ipfix.data(
                256,
                ipfix.names(ipfix.V4),
                [ipfix.v4_row("192.0.2.1", "198.51.100.1", 1, octets)],
            ),
        ]
    )
    data = frame(datagram)
    header = struct.pack(
        "<IIIII",
        interface_id,
        timestamp >> 32,
        timestamp & 0xFFFF_FFFF,
        len(data),
        len(data),
    )
    return block(6, header + data)


def received(seconds: int, nanoseconds: int, octets: int) -> dict:
    return {"time_received_ns": seconds * NS + nanoseconds, "bytes": octets}


def cases() -> list[Case]:
    return [
        Case(
            "pcapng_timestamp_resolution_and_offset",
            "Each interface of a pcapng file has its own clock. Five of them "
            "capture a packet a second apart: in microseconds, which is the "
            "unit when if_tsresol is absent; in nanoseconds (if_tsresol 9); "
            "in units of 2^-10 seconds (if_tsresol 0x8A); with an if_tsoffset "
            "that is the whole date; and with a negative if_tsoffset.",
            [
                section_header(),
                interface(),
                interface(resolution=9),
                interface(resolution=0x8A),
                interface(offset=START),
                interface(offset=-60),
                packet(0, START * 1_000_000 + 250_000, 100),
                packet(1, (START + 1) * NS + 5, 200),
                packet(2, (START + 2) * 1024 + 512, 300),
                packet(3, 3_000_000, 400),
                packet(4, (START + 64) * 1_000_000, 500),
            ],
            [
                received(START, 250_000_000, 100),
                received(START + 1, 5, 200),
                received(START + 2, 500_000_000, 300),
                received(START + 3, 0, 400),
                received(START + 4, 0, 500),
            ],
        ),
        Case(
            "pcapng_timestamp_offset_overflow",
            "An if_tsoffset of 2^63 - 1 seconds, which no clock gives, on the "
            "second interface. Its packet is read like the others, at a time "
            "that cannot be told and is given as 0, and the packets after it "
            "are read at their own time: the collector once stopped reading "
            "at such a packet.",
            [
                section_header(),
                interface(),
                interface(offset=INT64_MAX),
                packet(0, START * 1_000_000, 100),
                packet(1, START * 1_000_000, 200),
                packet(0, (START + 300) * 1_000_000, 300),
            ],
            [
                received(START, 0, 100),
                received(0, 0, 200),
                received(START + 300, 0, 300),
            ],
        ),
    ]


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    written = cases()
    names = [case.name for case in written]
    assert len(names) == len(set(names)), "duplicate case name"
    for stale in OUT_DIR.iterdir():
        if stale.stem not in names:
            stale.unlink()
    for case in written:
        (OUT_DIR / f"{case.name}.pcapng").write_bytes(b"".join(case.blocks))
        document = {"description": case.description, "flows": case.flows}
        (OUT_DIR / f"{case.name}.json").write_text(
            json.dumps(document, indent=2) + "\n"
        )
    print(f"{len(written)} cases written to {OUT_DIR}")


if __name__ == "__main__":
    main()
