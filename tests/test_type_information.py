"""RFC 5610 type records next to the definitions the operator gives with
`--ie-mapping`, an option the conformance cases cannot pass.

The capture is built with the encoders of the conformance cases.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "conformance"))

import ipfix
from values import HEX, U
from wire import write_pcap

UNSIGNED32, QUANTITY = 3, 1
ELEMENT = (1, 4, ipfix.PEN)


def test_a_type_record_does_not_replace_a_mapped_element(collect, tmp_path):
    """Section 3.9: a collector must not let a type record replace its own
    definition of an element."""
    scope, options = [(303, 2), (346, 4)], [(339, 1), (344, 1)]
    described, _ = ipfix.message(
        [
            ipfix.options_templates(ipfix.options_template(256, scope, options)),
            ipfix.options_data(
                256,
                ipfix.names(scope + options),
                [[U(1, 2), U(ipfix.PEN, 4), U(UNSIGNED32, 1), U(QUANTITY, 1)]],
            ),
        ]
    )
    sent, _ = ipfix.message(
        [
            ipfix.templates(ipfix.template(257, [ELEMENT])),
            ipfix.data(257, ipfix.names([ELEMENT]), [[HEX("c0000201")]]),
        ],
        sequence_number=1,
    )
    pcap = tmp_path / "capture.pcap"
    write_pcap(pcap, [described, sent])
    mapping = tmp_path / "mapping.csv"
    mapping.write_text(
        f"id,enterprise_number,name,data_type\n1,{ipfix.PEN},exampleMapped,ipv4Address\n"
    )

    def value(*args: str):
        lines = collect(pcap, "netflow", "--format", "raw", *args).splitlines()
        [record] = json.loads(lines[-1])["packet"]["sets"][-1]["records"]
        return record[ipfix.name(ELEMENT)]

    assert value() == 0xC0000201
    assert value("--ie-mapping", str(mapping)) == "192.0.2.1"
