"""3.1 Sequence Number at the collector: counts Data Records (options data
included), not template records; per Observation Domain; per UDP session
(source port); modulo 2^32; the number is that of the records sent BEFORE the
message (erratum 4396). A live collector, read through its metrics."""
import signal, socket, subprocess, sys, time, urllib.request
sys.path.insert(0, "/home/meirelbaz/rustflow/tests/conformance")
from ipfix import *
from values import IP, U

BIN = "/home/meirelbaz/rustflow/target/debug/rustflow"

def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]

def counters(metrics_port):
    text = urllib.request.urlopen(f"http://127.0.0.1:{metrics_port}/metrics", timeout=1).read().decode()
    totals = {}
    for line in text.splitlines():
        if line.startswith("#") or " " not in line:
            continue
        name, value = line.rsplit(" ", 1)
        name = name.split("{")[0]
        totals[name] = totals.get(name, 0) + int(float(value))
    return totals

def run(label, sends, per_port=False):
    """`sends` are (socket index, message payload)."""
    port, metrics_port = free_port(socket.SOCK_DGRAM), free_port(socket.SOCK_STREAM)
    collector = subprocess.Popen(
        [BIN, "collect", "--input", f"netflow://127.0.0.1:{port}?per_port={str(per_port).lower()}",
         "--format", "common", "--serialization", "discard",
         "--metrics-host", "127.0.0.1", "--metrics-port", str(metrics_port)],
        stderr=subprocess.DEVNULL)
    try:
        for _ in range(500):
            try:
                counters(metrics_port); break
            except OSError:
                time.sleep(0.02)
        socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
        for index, payload in sends:
            socks[index].sendto(payload, ("127.0.0.1", port))
            time.sleep(0.01)
        for _ in range(500):
            if counters(metrics_port).get("packets_received_total") == len(sends):
                break
            time.sleep(0.02)
        totals = counters(metrics_port)
    finally:
        collector.send_signal(signal.SIGTERM)
        collector.wait(timeout=10)
    keep = {k: v for k, v in totals.items() if k.startswith("sequence_") or k in ("packets_received_total", "flows_processed_total", "parse_errors_total", "undecoded_sets_total")}
    print(f"{label}: {keep}")
    return keep

def msg(sets, seq, domain=0):
    return message(sets, sequence_number=seq, domain=domain)[0].payload

t = templates(template(256, V4))
ot = options_templates(options_template(257, [(149, 4)], [(34, 4)]))
def rows(n):
    return data(256, names(V4), [v4_row("192.0.2.10", "192.0.2.20", 1, 100 + i) for i in range(n)])
opt = options_data(257, ["observationDomainId", "samplingInterval"], [[U(0, 4), U(10, 4)]])

# A: in order. templates do not count; options data records do.
run("A in order (expect 0 missing)", [
    (0, msg([t, ot], 0)),            # templates only: +0
    (0, msg([rows(2)], 0)),          # +2
    (0, msg([opt], 2)),              # options record: +1
    (0, msg([t, rows(3)], 3)),       # template and 3 records: +3
    (0, msg([t, ot], 6)),            # templates only: +0
    (0, msg([rows(1)], 6)),
])
# B: if options records were NOT counted by the exporter, the collector sees a restart/late
run("B exporter that does not count the options record (expect a late/recovered or missing sign)", [
    (0, msg([t, ot], 0)),
    (0, msg([rows(2)], 0)),
    (0, msg([opt], 2)),
    (0, msg([rows(3)], 2)),
    (0, msg([rows(1)], 5)),
])
# C: a gap of 3 records
run("C three records lost (expect missing 3)", [
    (0, msg([t], 0)), (0, msg([rows(2)], 0)), (0, msg([rows(1)], 5)), (0, msg([rows(1)], 6)),
])
# D: sequence number as the count AFTER the message (the wrong reading of 3.1)
run("D sequence counts through this message (wrong reading; expect a gap on the 2nd data message)", [
    (0, msg([t], 0)), (0, msg([rows(2)], 2)), (0, msg([rows(3)], 5)),
])
# E: two observation domains number their records apart
run("E two domains (expect 0 missing)", [
    (0, msg([t], 0, 1)), (0, msg([t], 0, 2)),
    (0, msg([rows(2)], 0, 1)), (0, msg([rows(5)], 0, 2)), (0, msg([rows(1)], 2, 1)), (0, msg([rows(1)], 5, 2)),
])
# F: wrap at 2^32
run("F wrap (expect 0 missing)", [
    (0, msg([t], 0xFFFFFFFE)), (0, msg([rows(1)], 0xFFFFFFFE)), (0, msg([rows(3)], 0xFFFFFFFF)), (0, msg([rows(1)], 2)),
])
# G: two source ports, each its own count, default (per_port=false) and per_port=true
two = [
    (0, msg([t], 0)), (1, msg([t], 0)),
    (0, msg([rows(2)], 0)), (1, msg([rows(4)], 0)), (0, msg([rows(1)], 2)), (1, msg([rows(1)], 4)),
]
run("G two UDP sessions, per_port=false (expect 0 missing)", two)
run("G two UDP sessions, per_port=true (expect 0 missing)", two, per_port=True)
# H: undecoded set (no template): the count is unknown, the next is not judged
run("H data without a template (expect 0 missing, 1 undecoded)", [
    (0, msg([rows(2)], 0)), (0, msg([t], 2)), (0, msg([rows(1)], 2)), (0, msg([rows(1)], 3)),
])
