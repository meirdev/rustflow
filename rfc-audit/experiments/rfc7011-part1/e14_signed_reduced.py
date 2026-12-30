"""6.2 with erratum 7875: reduced-size encoding of signed64 (1 to 7 octets)
and signed16 (1 octet), types IANA has no element of, so described with RFC
5610 type records. Negative values drop leading ones: the sign is kept."""
from harness import *
from ipfix import *
from values import S, STR, U

SIGNED16, SIGNED64, QUANTITY = 6, 8, 1
scope = [(303, 2), (346, 4)]
options = [(339, 1), (344, 1), (341, VARIABLE)]
described = [(10 + n, SIGNED64, f"exampleSigned64In{n}") for n in range(1, 9)] + [(20, SIGNED16, "exampleSigned16In1"), (21, SIGNED16, "exampleSigned16In2")]
type_rows = [[U(i, 2), U(PEN, 4), U(t, 1), U(QUANTITY, 1), short(STR(label))] for i, t, label in described]
specs = [(10 + n, n, PEN) for n in range(1, 9)] + [(20, 1, PEN), (21, 2, PEN)]
lowest = [S(-(2 ** (8 * n - 1)), n) for n in range(1, 9)] + [S(-128, 1), S(-32768, 2)]
minus_one = [S(-1, n) for n in range(1, 9)] + [S(-1, 1), S(-1, 2)]
highest = [S(2 ** (8 * n - 1) - 1, n) for n in range(1, 9)] + [S(127, 1), S(32767, 2)]
packets = [
    message([options_templates(options_template(256, scope, options), padding=b"\0\0")]),
    message([options_data(256, names(scope + options), type_rows)]),
    message([templates(template(257, specs)), data(257, names(specs), [lowest, minus_one, highest])], sequence_number=len(type_rows)),
]
c, raw, _ = check("e14_signed_reduced", packets)
print(json.dumps(raw[-1]["packet"]["sets"][-1], separators=(",", ":"))[:900])
