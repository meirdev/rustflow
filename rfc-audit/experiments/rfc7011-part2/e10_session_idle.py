"""9.3: session state is discarded after an idle timeout.  A sampling rate
(options record scoped to the observation domain) and a template; a flow 1 s
later has the rate.  After 601 s of silence the template is sent again (not
the options record) with a flow: is the rate still applied?
Second run: the exporter keeps sending data every 300 s but never repeats the
options record: does the rate outlive 600 s?"""
from lib import *
m, t, T, d = X.message, X.template, X.templates, X.data
OT, ot, od = X.options_templates, X.options_template, X.options_data
V4 = X.V4
row = X.v4_row("192.0.2.1", "198.51.100.1", 1, 100)
scope, opts = [(149, 4)], [(34, 4)]     # observationDomainId -> samplingInterval
okeys = [X.name((149,)), X.name((34,))]
first = [
    m([T(t(256, V4)), OT(ot(257, scope, opts))], domain=1),
    m([od(257, okeys, [[U(1, 4), U(100, 4)]])], domain=1),
    m([d(256, X.names(V4), [row])], sequence_number=1, domain=1),
]
idle = first + [X.after(601, m([T(t(256, V4)), d(256, X.names(V4), [row])], sequence_number=2, domain=1))]
lines, _ = run("e10_idle", idle, fmt="common")
print("idle 601 s:", [(f.get("bytes"), f.get("sampling_rate")) for f in lines])
busy = first + [
    X.after(300, m([T(t(256, V4)), d(256, X.names(V4), [row])], sequence_number=2, domain=1)),
    X.after(301, m([T(t(256, V4)), d(256, X.names(V4), [row])], sequence_number=3, domain=1)),
]
lines, _ = run("e10_busy", busy, fmt="common")
print("data every 300 s, options never repeated:", [(f.get("bytes"), f.get("sampling_rate")) for f in lines])
