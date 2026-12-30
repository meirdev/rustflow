"""Protocol conformance: replay each capture under `fixtures/conformance/`
and compare what rustflow makes of it, the packets as `--format raw` prints
them and the flows as `--format common` does.

The packets are compared with the expected result beside the capture, which
is written from the specifications and not recorded from rustflow;
`fixtures/conformance/INDEX.md` lists the cases. The flows are compared
with those recorded from rustflow under `fixtures/snapshots/conformance/`,
and with what the case itself says of them, if it is about the conversion.
Each capture is also read by Wireshark, where it is installed, to check the
capture itself.
"""

import pytest

from conformance.check import (
    RECORDED_DIR,
    fixtures,
    flow_problems,
    packet_problems,
    tshark_differences,
    tshark_installed,
)

FIXTURES = fixtures()
CASES = pytest.mark.parametrize("fixture", FIXTURES, ids=[f.id for f in FIXTURES])


def params():
    for fixture in FIXTURES:
        deviation = fixture.document.get("deviation")
        marks = [pytest.mark.xfail(reason=deviation, strict=True)] if deviation else []
        yield pytest.param(fixture, id=fixture.id, marks=marks)


@pytest.mark.parametrize("fixture", list(params()))
def test_rustflow_reads_what_the_specification_says(rustflow_bin, fixture):
    problems = packet_problems(rustflow_bin, fixture)
    assert not problems, "\n".join(problems)


@CASES
def test_the_common_flows_are_as_recorded_and_stated(rustflow_bin, fixture):
    problems = flow_problems(rustflow_bin, fixture)
    assert not problems, "\n".join(problems)


def test_no_flows_are_recorded_for_a_case_that_is_gone():
    recorded = set(RECORDED_DIR.glob("*/*.json"))
    assert recorded <= {fixture.recorded for fixture in FIXTURES}


@pytest.mark.skipif(not tshark_installed(), reason="tshark is not installed")
@CASES
def test_wireshark_reads_the_capture_the_same_way(fixture):
    problems = tshark_differences(fixture)
    assert not problems, "\n".join(problems)
