"""What the NetFlow v9 and IPFIX parsers decide where the RFCs do not: how
many empty fields a template may have, how many templates an exporter may
have, and when a conflict between two definitions of an element ends.

The captures are built with the encoders of the conformance cases.
"""

import json
import sys
from dataclasses import replace
from itertools import batched
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "conformance"))

import ipfix
import netflow_v9
from values import U
from wire import Datagram, write_pcap

PROTOCOL, PADDING = 4, 210
# Three records of a template whose only field with octets is PROTOCOL.
RECORDS = bytes([6, 17, 6])


@pytest.fixture
def last_set(collect, tmp_path):
    """The set the last datagram holds, as `--format raw` prints it."""

    def read(datagrams: list[Datagram], *args: str) -> dict:
        pcap = tmp_path / "capture.pcap"
        write_pcap(pcap, datagrams)
        lines = collect(pcap, "netflow", "--format", "raw", *args).splitlines()
        assert len(lines) == len(datagrams)
        packet = json.loads(lines[-1])["packet"]
        [last] = packet.get("sets") or packet["flow_sets"]
        return last

    return read


def fields(empty: int) -> list[tuple[int, int]]:
    return [(PROTOCOL, 1)] + [(PADDING, 0)] * empty


def ipfix_data(empty: int) -> list[Datagram]:
    template = ipfix.templates(ipfix.template(256, fields(empty)))
    data = ipfix.undecoded(256, RECORDS)
    return [ipfix.message([template])[0], ipfix.message([data])[0]]


def netflow_v9_data(empty: int) -> list[Datagram]:
    template = netflow_v9.templates(netflow_v9.template(256, fields(empty)))
    data = netflow_v9.undecoded(256, RECORDS)
    return [netflow_v9.packet(1, [template])[0], netflow_v9.packet(3, [data])[0]]


@pytest.mark.parametrize("datagrams", [ipfix_data, netflow_v9_data])
def test_a_template_of_mostly_empty_fields_is_not_decoded(last_set, datagrams):
    """An empty field takes no octets but still makes a value in every
    record, so a small message could take gigabytes."""
    decoded = last_set(datagrams(empty=15))
    assert decoded["type"] == "data"
    assert len(decoded["records"]) == 3

    assert last_set(datagrams(empty=16)) == {
        "type": "undecoded",
        "set_id": 256,
        "body": RECORDS.hex(),
    }


def test_a_list_by_a_template_of_mostly_empty_fields_is_not_decoded(last_set):
    sub_template_list = [(292, ipfix.VARIABLE)]
    any_of_them = 0xFF
    content = bytes([any_of_them]) + (256).to_bytes(2) + RECORDS

    def read(empty: int) -> dict:
        templates = ipfix.templates(
            ipfix.template(256, fields(empty)),
            ipfix.template(257, sub_template_list),
        )
        data = ipfix.undecoded(257, bytes([len(content)]) + content)
        messages = [ipfix.message([templates]), ipfix.message([data])]
        [record] = last_set([datagram for datagram, _ in messages])["records"]
        return record["subTemplateList"]

    assert len(read(empty=15)["records"]) == 3
    assert read(empty=16) == ipfix.sub_listed(any_of_them, 256, data=RECORDS)


def test_an_element_defined_in_two_ways_is_known_again_later(last_set):
    """The conflict lasts for the template timeout, even when the exporter
    keeps sending one of the definitions."""
    UNSIGNED8, SIGNED8 = 1, 5
    scope, options = [(303, 2), (346, 4)], [(339, 1)]
    element = [(5, 1, ipfix.PEN)]

    def described(data_type: int) -> Datagram:
        row = [U(5, 2), U(ipfix.PEN, 4), U(data_type, 1)]
        datagram, _ = ipfix.message(
            [
                ipfix.options_templates(ipfix.options_template(256, scope, options)),
                ipfix.options_data(256, ipfix.names(scope + options), [row]),
            ]
        )
        return replace(datagram, after=600)

    def value(definitions: list[int]):
        """What 0xff is read as after definitions ten minutes apart."""
        template = ipfix.templates(ipfix.template(257, element))
        datagrams = [
            *map(described, definitions),
            ipfix.message([template])[0],
            ipfix.message([ipfix.undecoded(257, b"\xff")])[0],
        ]
        [record] = last_set(datagrams, "--template-timeout", "30m")["records"]
        [value] = record.values()
        return value

    assert value([UNSIGNED8]) == 255
    assert value([UNSIGNED8, SIGNED8]) == "ff"
    assert value([UNSIGNED8] + [SIGNED8] * 3) == "ff"
    assert value([UNSIGNED8] + [SIGNED8] * 4) == -1


def test_one_template_too_many_takes_the_place_of_one_of_the_oldest(collect, tmp_path):
    """An exporter's 4097th template makes room for itself by dropping one
    of those nearest the end of their lifetime."""
    ids = range(256, 256 + 4097)
    templates = [ipfix.template(template_id, [(1, 4)]) for template_id in ids]
    data = [ipfix.undecoded(template_id, U(1, 4).wire) for template_id in ids]
    # A second apart, so the first message's templates are the oldest.
    messages = [
        ipfix.message([ipfix.templates(*some)]) for some in batched(templates, 1000)
    ]
    messages += [ipfix.message(list(some)) for some in batched(data, 1000)]
    pcap = tmp_path / "capture.pcap"
    write_pcap(pcap, [datagram for datagram, _ in messages])

    lines = collect(pcap, "netflow", "--format", "raw").splitlines()
    sets = [s for line in lines[5:] for s in json.loads(line)["packet"]["sets"]]
    [dropped] = [s["set_id"] for s in sets if s["type"] == "undecoded"]
    assert dropped in ids[:1000]
    assert [s["type"] for s in sets].count("data") == 4096
