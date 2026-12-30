"""3.4.1 / 3.4.2.2 Template ID (> 255): template records with IDs 0..255 and
non-zero field count; empty template sets; withdrawal followed by a template
in one set."""
from harness import *
from ipfix import *

good = templates(template(256, V4))
row = data(256, names(V4), [v4_row("192.0.2.10", "192.0.2.20", 1, 100)])
ok = message([good, row])

for tid in (0, 1, 2, 3, 4, 255):
    bad = templates(template(tid, V4))
    show(f"e2_template_id_{tid}", [message([good, bad, row]), ok])

for tid in (0, 2, 3, 255):
    bad = options_templates(options_template(tid, [(149, 4)], [(34, 4)]))
    show(f"e2_options_template_id_{tid}", [message([good, bad, row]), ok])

# Template ID 3 with Field Count 0 in a Template Set (the all-options
# withdrawal ID in the wrong kind of Set), and ID 2 in an Options Template Set.
show("e2_wrong_all_withdrawal_in_template_set", [message([good, templates(template(3, [])), row]), ok])
show("e2_wrong_all_withdrawal_in_options_set", [message([good, options_templates(options_withdrawal(2)), row]), ok])

# Empty Template Set and Options Template Set (Set Length 4).
empty_t = Pair(a_set(2, b""), None)
empty_o = Pair(a_set(3, b""), None)
show("e2_empty_template_sets", [message([empty_t, empty_o, good, row])])

# A withdrawal (Field Count 0) and then a template in the same Set.
mixed = templates(template(300, []), template(301, V4))
row301 = data(301, names(V4), [v4_row("192.0.2.30", "192.0.2.40", 3, 300)])
show("e2_withdrawal_then_template", [message([mixed, row301])])
mixed_o = options_templates(options_withdrawal(400), options_template(401, [(149, 4)], [(34, 4)]))
show("e2_options_withdrawal_then_template", [message([mixed_o, options_data(401, ["observationDomainId", "samplingInterval"], [[U(7, 4), U(100, 4)]])])])
