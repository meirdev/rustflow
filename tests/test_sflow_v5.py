"""sFlow v5 where a replayed conformance capture cannot reach: what the
counters of a listening collector say of samples that do not parse."""

import socket

from packets import sflow_v5
from packets.wire import Pair
from test_sequence import listening


def flow_sample() -> Pair:
    header = sflow_v5.sampled_ethernet(
        64, "02:00:00:00:00:01", "02:00:00:00:00:02", 0x0800
    )
    return sflow_v5.flow_sample(1, (0, 1), 100, 100, 0, (0, 1), (0, 2), [header])


def test_a_standard_sample_that_does_not_parse_is_counted(rustflow_bin):
    cut = sflow_v5.unknown(0, 1, bytes(8))
    of_a_vendor = sflow_v5.unknown(4413, 1, bytes(8))
    of_a_later_format = sflow_v5.unknown(0, 99, bytes(8))
    samples = [flow_sample(), cut, of_a_vendor, of_a_later_format]
    datagram, _ = sflow_v5.datagram(samples)

    with (
        listening(rustflow_bin, "sflow") as collector,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as agent,
    ):
        collector.receive(agent, datagram.payload)
        # A datagram is counted before what it holds is.
        collector.receive(agent, sflow_v5.datagram([], sequence_number=2)[0].payload)
        assert collector.total("flows_processed") == 1
        assert collector.total("undecoded_samples") == 1
