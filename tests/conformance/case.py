"""A conformance case: a capture and what a collector must make of it."""

from dataclasses import dataclass, field

from packets.wire import Datagram

NS = 1_000_000_000


@dataclass
class Case:
    """One capture and what a collector must make of it.

    `expected` is the packets `rustflow collect --format raw` prints, in
    capture order; a datagram that must be discarded has no entry.
    `tshark` maps Wireshark field names to every value the field takes in
    the capture, in order: a second, unrelated reading of the same bytes.
    `clean` says Wireshark must find nothing malformed in the capture.
    `flows`, for a case about the conversion to common flows, is the fields
    it is about in each flow `rustflow collect --format common` prints,
    `None` for one the flow must not have.
    `deviation` says why rustflow is known not to give `expected`.
    """

    name: str
    reference: str
    description: str
    datagrams: list[Datagram]
    expected: list[dict]
    tshark: dict[str, list[str]] = field(default_factory=dict)
    clean: bool = True
    flows: list[dict] | None = None
    deviation: str | None = None


def case(name, reference, description, packets, **kwargs) -> Case:
    """A case from its datagrams in capture order, each with the packet the
    collector prints for it, or `None` for one it must discard."""
    return Case(
        name,
        reference,
        description,
        [datagram for datagram, _ in packets],
        [text for _, text in packets if text is not None],
        **kwargs,
    )
