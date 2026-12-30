"""Capture files rustflow cannot read all of: it says so rather than pass over
the packets in silence."""

import struct
import subprocess
from pathlib import Path

import pytest

from edge_cases.generate import block, interface, packet, section_header

IEEE802_11 = 105
SKIPPED = "Skipped 2 packets of {}: "


@pytest.fixture
def read(rustflow_bin):
    def run(
        *captures: Path, exit_code: int = 0, protocol: str = "netflow"
    ) -> tuple[int, str]:
        """How many flows they give, and what is logged."""
        inputs = [
            arg for path in captures for arg in ("--input", f"{protocol}+pcap://{path}")
        ]
        result = subprocess.run(
            [rustflow_bin, "collect", *inputs, "--format", "common"],
            capture_output=True, timeout=30,
        )  # fmt: skip
        assert result.returncode == exit_code, result.stderr.decode()
        return len(result.stdout.splitlines()), result.stderr.decode()

    return run


def test_a_link_type_that_is_not_supported(read, tmp_path):
    capture = tmp_path / "wireless.pcap"
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, IEEE802_11)
    record = struct.pack("<IIII", 0, 0, 4, 4) + bytes(4)
    capture.write_bytes(header + record * 2)

    flows, log = read(capture)
    assert flows == 0
    assert SKIPPED.format(capture) in log


def test_pcapng_blocks_that_are_not_supported(read, tmp_path):
    """The Simple Packet Block and the obsolete Packet Block, beside an
    Enhanced Packet Block."""
    simple = block(3, struct.pack("<I", 4) + bytes(4))
    obsolete = block(2, struct.pack("<HHIIII", 0, 0, 0, 0, 4, 4) + bytes(4))
    capture = tmp_path / "blocks.pcapng"
    capture.write_bytes(
        section_header() + interface() + simple + obsolete + packet(0, 0, 100)
    )

    flows, log = read(capture)
    assert flows == 1
    assert SKIPPED.format(capture) in log


def test_packets_that_are_not_udp_are_nothing_to_warn_of(read, tmp_path):
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    arp = bytes(12) + b"\x08\x06" + bytes(28)
    capture = tmp_path / "arp.pcap"
    capture.write_bytes(header + struct.pack("<IIII", 0, 0, 42, 42) + arp)

    flows, log = read(capture)
    assert flows == 0
    assert "Skipped" not in log


def test_a_cut_capture_gives_the_flows_before_the_cut(read, tmp_path, pcap_dir):
    whole = pcap_dir / "netflow_v5_sanity.pcap"
    cut = tmp_path / "cut.pcap"
    cut.write_bytes(whole.read_bytes()[:-1])

    flows, log = read(cut, exit_code=1)
    all_flows, _ = read(whole)
    assert 0 < flows < all_flows
    assert log.count(f"Failed to read the rest of {cut}: ") == 1

    # The other captures are still read to their end.
    assert read(cut, whole, exit_code=1)[0] == flows + all_flows


def test_a_capture_of_the_other_protocol_says_why_it_gives_no_flows(read, pcap_dir):
    capture = pcap_dir / "sflow_v5_sanity.pcap"
    flows, log = read(capture)
    assert flows == 0
    assert log.count("Failed to decode a datagram from ") == 1
    assert f"({capture}): unknown version 0" in log
