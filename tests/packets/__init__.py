"""Writes NetFlow, IPFIX and sFlow packets, and captures of them, for the
tests.

Each encoder follows its specification and imports nothing from rustflow.
It gives the bytes of a packet, and the packet as `rustflow collect
--format raw` prints it.
"""
