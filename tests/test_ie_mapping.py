"""`--ie-mapping`: the elements a CSV file defines, and what is said of rows
that are wrong or replace a standard element."""

import json
import subprocess

import pytest

from packets import netflow_v9
from packets.wire import Pair, write_pcap

HEADER = "id,enterprise_number,name,data_type\n"


@pytest.fixture
def run(rustflow_bin, pcap_dir, tmp_path):
    def run(rows: str, *args: str, capture=pcap_dir / "ipfix_sanity.pcap"):
        """Collects common flows with the elements of `rows`."""
        mapping = tmp_path / "mapping.csv"
        mapping.write_text(HEADER + rows)
        return subprocess.run(
            [
                rustflow_bin, "collect", "--input", f"netflow+pcap://{capture}",
                "--format", "common", "--ie-mapping", mapping, *args,
            ],
            capture_output=True, text=True, timeout=30,
        )  # fmt: skip

    return run


def test_a_netflow_v9_field_type_can_use_all_16_bits(run, tmp_path):
    """RFC 3954 gives the field type no enterprise bit, and Cisco's firewalls
    send the user name as 40000."""
    record = b"alice" + bytes([0xC0, 0, 2, 1])
    data = (256).to_bytes(2) + (4 + len(record) + 3).to_bytes(2) + record + bytes(3)
    template = netflow_v9.template(256, [(40000, 5), (33000, 4)])
    packet, _ = netflow_v9.packet(
        2, [netflow_v9.templates(template), Pair(data, None)], sequence_number=0
    )
    capture = tmp_path / "firewall.pcap"
    write_pcap(capture, [packet])

    result = run(
        "40000,,firewallUser,string\n33000,,aclAddress,ipv4Address\n",
        "--extra-field", "user=firewallUser", "--extra-field", "acl=33000",
        "--fields", "user,acl",
        capture=capture,
    )  # fmt: skip
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"user": "alice", "acl": "192.0.2.1"}


def test_a_row_that_replaces_a_standard_element_is_warned_of(run):
    result = run("1,,exampleAppId,string\n")
    assert result.returncode == 0
    assert (
        "Element 1, octetDeltaCount of type unsigned64, is replaced by "
        "exampleAppId of type string"
    ) in result.stderr

    # The same definition again changes nothing.
    assert "replaced" not in run("1,,octetDeltaCount,unsigned64\n").stderr
    assert "replaced" not in run("1,9,exampleAppId,string\n").stderr


def test_enterprise_number_0_is_that_of_the_standard_elements(run):
    result = run("500,0,example,string\n", "--extra-field", "e=500")
    assert result.returncode == 0, result.stderr


def test_spaces_around_the_values_are_left_out(run):
    result = run("1, 9, example , string\n", "--extra-field", "e=example")
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("rows", "message"),
    [
        pytest.param(
            "1,9,a,string\n1,9,b,string\n",
            "line 3: element 9/1 is defined twice",
            id="same_id_twice",
        ),
        pytest.param("1,9,,string\n", "the element has no name", id="no_name"),
        pytest.param(
            "1,9,a,uint32\n",
            "unknown data type 'uint32', expected one of IPFIX's, such as unsigned32",
            id="unknown_type",
        ),
        pytest.param(
            "40000,9,a,string\n",
            "element ID 40000 of an enterprise does not fit in 15 bits",
            id="enterprise_id_over_15_bits",
        ),
    ],
)
def test_a_row_that_is_refused(run, rows, message):
    result = run(rows)
    assert result.returncode != 0
    assert message in result.stderr
    assert f"line {len(rows.splitlines()) + 1}" in result.stderr


@pytest.mark.parametrize(
    ("number", "message"),
    [
        (999, "number 999 is not between 1000 and 536870911"),
        (19500, "number 19500 is one that protobuf reserves, 19000 to 19999"),
    ],
)
def test_a_protobuf_number_that_is_refused(run, number, message):
    result = run("", "--extra-field", f"v=ipVersion@{number}")
    assert result.returncode != 0
    assert message in result.stderr
