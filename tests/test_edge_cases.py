"""Edge cases: replay each capture under `fixtures/edge_cases/` and compare
the flows rustflow reads with the fields the case lists for them.

The captures are of what an exporter does not decide, such as the capture
file's own timestamps; `edge_cases/generate.py` writes them.
"""

import json

import pytest

from conftest import FIXTURES_DIR

CASES = sorted((FIXTURES_DIR / "edge_cases").glob("*.json"))


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.stem)
def test_rustflow_reads_the_capture(collect, case):
    expected = json.loads(case.read_text())["flows"]

    out = collect(case.with_suffix(".pcapng"), "netflow", "--format", "common")

    flows = [json.loads(line) for line in out.splitlines()]
    assert len(flows) == len(expected)
    for flow, fields in zip(flows, expected):
        assert {name: flow.get(name) for name in fields} == fields
