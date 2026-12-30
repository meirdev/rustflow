"""RFC 3954 section 5.1 (and erratum 2979): the sequence number counts the
export packets of one observation domain; the collector SHOULD use it to
tell that packets were missed, per source address, port and source ID.
Needs a listening collector for its counters."""
import signal, socket, subprocess, sys, time, urllib.request
from harness import BIN, HERE
from netflow_v9 import V4, V4_NAMES, data, packet, template, templates, v4_row

def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]

def counters(port):
    text = urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=1).read().decode()
    totals = {}
    for line in text.splitlines():
        if line.startswith("#") or " " not in line:
            continue
        name, value = line.rsplit(" ", 1)
        name = name.split("{")[0]
        totals[name] = totals.get(name, 0) + int(float(value))
    return totals

def wait(cond):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            if cond():
                return
        except OSError:
            pass
        time.sleep(0.02)
    raise SystemExit("timed out")

def scenario(label, sends, per_port=False):
    """sends: list of (socket index, source_id, sequence_number, records)."""
    port, metrics = free_port(socket.SOCK_DGRAM), free_port(socket.SOCK_STREAM)
    log = open(HERE / "e2_collector.log", "w")
    collector = subprocess.Popen(
        [BIN, "collect", "--input", f"netflow://127.0.0.1:{port}?per_port={str(per_port).lower()}",
         "--format", "common", "--serialization", "discard",
         "--metrics-host", "127.0.0.1", "--metrics-port", str(metrics)],
        stdout=subprocess.DEVNULL, stderr=log)
    try:
        wait(lambda: counters(metrics) is not None)
        socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
        for i, (sock, source_id, seq, records) in enumerate(sends):
            rows = [v4_row("192.0.2.1", "198.51.100.1", 1, 100)] * records
            sets = [templates(template(256, V4)), data(256, V4_NAMES, rows)]
            datagram, _ = packet(records + 1, sets, sequence_number=seq, source_id=source_id)
            socks[sock].sendto(datagram.payload, ("127.0.0.1", port))
            time.sleep(0.01)
        wait(lambda: counters(metrics).get("packets_received_total") == len(sends))
        totals = counters(metrics)
    finally:
        collector.send_signal(signal.SIGTERM)
        collector.wait(timeout=10)
        log.close()
    seq = {k: v for k, v in totals.items() if k.startswith("sequence_")}
    print(label, "->", seq, "flows", totals.get("flows_processed_total"), "exit", collector.returncode)

# One stream, packets of 1, 5 and 30 records, numbered 0,1,2: in order if a
# packet moves the number on by one, whatever it holds.
scenario("in order, packets of 1/5/30 records",
         [(0, 1, 0, 1), (0, 1, 1, 5), (0, 1, 2, 30), (0, 1, 3, 1)])
# A gap: 0,1,2,6 -> 3 missing.
scenario("gap of 3", [(0, 1, 0, 1), (0, 1, 1, 1), (0, 1, 2, 1), (0, 1, 6, 1)])
# Two source IDs from one socket, each numbering its own packets.
scenario("two source IDs interleaved",
         [(0, 1, 0, 1), (0, 2, 500, 1), (0, 1, 1, 1), (0, 2, 501, 1), (0, 1, 2, 1), (0, 2, 502, 1)])
# Two sockets (ports), same source ID, each its own numbering (erratum 2979).
scenario("two ports, one source ID, per_port=false",
         [(0, 1, 0, 1), (1, 1, 9000, 1), (0, 1, 1, 1), (1, 1, 9001, 1), (0, 1, 2, 1), (1, 1, 9002, 1)])
# Late packet: 0,2,1,3 -> gap 1 then recovered 1.
scenario("swapped pair", [(0, 1, 0, 1), (0, 1, 2, 1), (0, 1, 1, 1), (0, 1, 3, 1)])
# Restart: 1000000, 1000001, then 0, 1.
scenario("restart", [(0, 1, 1000000, 1), (0, 1, 1000001, 1), (0, 1, 0, 1), (0, 1, 1, 1)])
# Wrap: 0xFFFFFFFF then 0.
scenario("wrap", [(0, 1, 0xFFFFFFFE, 1), (0, 1, 0xFFFFFFFF, 1), (0, 1, 0, 1), (0, 1, 1, 1)])
