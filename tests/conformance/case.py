"""A conformance case: a capture and what a collector must make of it."""

from dataclasses import dataclass, field

from flows import common_flows

from packets.wire import Datagram, capture_times


@dataclass
class Case:
    """One capture and what a collector must make of it.

    `expected` is the packets `rustflow collect --format raw` prints, in
    capture order; a datagram that must be discarded has no entry.
    `tshark` maps Wireshark field names to every value the field takes in
    the capture, in order: a second, unrelated reading of the same bytes.
    `clean` says Wireshark must find nothing malformed in the capture.
    `flows` is the common flows `rustflow collect --format common` prints,
    which `case` derives from `expected` (see flows.py).
    `deviation` says why rustflow is known not to give `expected`.
    """

    name: str
    reference: str
    description: str
    datagrams: list[Datagram]
    expected: list[dict]
    tshark: dict[str, list[str]] = field(default_factory=dict)
    clean: bool = True
    flows: list[dict] = field(default_factory=list)
    deviation: str | None = None


def case(name, reference, description, packets, **kwargs) -> Case:
    """A case from its datagrams in capture order, each with the packet the
    collector prints for it, or `None` for one it must discard."""
    times = capture_times([datagram for datagram, _ in packets])
    received = [
        (time, datagram.src, text)
        for time, (datagram, text) in zip(times, packets)
        if text is not None
    ]
    return Case(
        name,
        reference,
        description,
        [datagram for datagram, _ in packets],
        [text for _, _, text in received],
        flows=common_flows(received),
        **kwargs,
    )
