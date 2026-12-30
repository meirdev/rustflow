"""9, 10.3.2, 11.6: what the collector's sequence counters say for IPFIX.
A listening collector on loopback; counters read after each scenario."""
import signal, socket, struct, subprocess, time, urllib.request
from lib import *

def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]

def counters(mp):
    text = urllib.request.urlopen(f"http://127.0.0.1:{mp}/metrics", timeout=1).read().decode()
    tot = {}
    for line in text.splitlines():
        if line.startswith("#") or " " not in line: continue
        n, v = line.rsplit(" ", 1); n = n.split("{")[0]
        tot[n] = tot.get(n, 0) + int(float(v))
    return tot

def wait(cond):
    end = time.monotonic() + 10
    while time.monotonic() < end:
        try:
            if cond(): return
        except OSError: pass
        time.sleep(0.02)
    raise SystemExit("timeout")

port, mp = free_port(socket.SOCK_DGRAM), free_port(socket.SOCK_STREAM)
col = subprocess.Popen([BIN, "collect", "--input", f"netflow://127.0.0.1:{port}", "--format", "common",
    "--serialization", "discard", "--metrics-host", "127.0.0.1", "--metrics-port", str(mp)],
    stderr=open(HERE / "e05_collector.log", "w"), env={"RUST_LOG": "debug", "PATH": "/usr/bin:/bin"})
KEYS = ["packets_received_total", "flows_processed_total", "sequence_missing_total", "sequence_recovered_total",
        "sequence_restarts_total", "undecoded_sets_total", "parse_errors_total"]
try:
    wait(lambda: counters(mp) is not None)
    V4 = X.V4
    scope, options = [(141, 4)], [(41, 4)]
    tm = lambda dom, seq: X.message([X.templates(X.template(256, V4)), X.options_templates(X.options_template(257, scope, options))], sequence_number=seq, domain=dom)[0].payload
    def dm(dom, seq, n):
        rows = [X.v4_row("192.0.2.1", "198.51.100.1", 1, 100)] * n
        return X.message([X.data(256, X.names(V4), rows)], sequence_number=seq, domain=dom)[0].payload
    om = lambda dom, seq: X.message([X.options_data(257, ["lineCardId", X.name((41,))], [[U(1, 4), U(10, 4)]])], sequence_number=seq, domain=dom)[0].payload
    um = lambda dom, seq: X.message([X.undecoded(999, bytes(16))], sequence_number=seq, domain=dom)[0].payload
    sent = 0
    last = {k: 0 for k in KEYS}
    def scenario(name, sends):
        """sends: list of (socket, payload)"""
        global sent, last
        for s, p in sends:
            s.sendto(p, ("127.0.0.1", port)); time.sleep(0.01)
        sent += len(sends)
        wait(lambda: counters(mp).get("packets_received_total", 0) == sent)
        now = counters(mp)
        delta = {k.replace("_total", ""): now.get(k, 0) - last[k] for k in KEYS if now.get(k, 0) - last[k]}
        last = {k: now.get(k, 0) for k in KEYS}
        print(f"{name}: {delta}")
    a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); a.bind(("127.0.0.1", 0))
    b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); b.bind(("127.0.0.1", 0))
    scenario("S1 in order (templates do not count, options data does)",
             [(a, tm(1, 0)), (a, dm(1, 0, 2)), (a, om(1, 2)), (a, tm(1, 3)), (a, dm(1, 3, 1)), (a, dm(1, 4, 1))])
    scenario("S2 five records lost", [(a, dm(1, 10, 1))])            # expected 5
    scenario("S3 swapped pair (3 records then 1)", [(a, dm(1, 14, 1)), (a, dm(1, 11, 3))])   # expected 11; gap 3, then recovered 3
    scenario("S4 the last message again (duplicate)", [(a, dm(1, 14, 1))])
    scenario("S4b a message from before, again (duplicate, nothing missing)", [(a, dm(1, 11, 3))])
    scenario("S5 restart at 0", [(a, dm(1, 0, 1))] )
    scenario("S6 wrap at 2^32", [(a, tm(2, 2**32 - 2)), (a, dm(2, 2**32 - 2, 4)), (a, dm(2, 2, 1))])
    scenario("S5b restart at 0 after 5000 records", [(a, tm(8, 0)), (a, dm(8, 5000, 1)), (a, dm(8, 0, 1)), (a, dm(8, 1, 1))])
    scenario("S5c restart at 0 after 500 records (inside the late window)", [(a, tm(9, 0)), (a, dm(9, 500, 1)), (a, tm(9, 0)), (a, dm(9, 0, 1)), (a, dm(9, 1, 1)), (a, dm(9, 5, 1))])
    scenario("S7 two domains interleaved", [(a, tm(3, 0)), (a, tm(4, 0)), (a, dm(3, 0, 2)), (a, dm(4, 0, 1)), (a, dm(3, 2, 2)), (a, dm(4, 1, 1))])
    scenario("S8 two source ports, one domain, each from 0 (no per_port)", [(a, tm(5, 0)), (a, dm(5, 0, 2)), (b, dm(5, 0, 1)), (a, dm(5, 2, 2)), (b, dm(5, 1, 1))])
    scenario("S9 loss right after an undecoded set goes unseen", [(a, tm(6, 0)), (a, dm(6, 0, 1)), (a, um(6, 1)), (a, dm(6, 50, 1)), (a, dm(6, 51, 1))])
    scenario("S10 one far-ahead number, then the real stream", [(a, tm(7, 0)), (a, dm(7, 0, 1)), (a, dm(7, 1_000_000, 1)), (a, dm(7, 1, 1)), (a, dm(7, 2, 1))])
    scenario("S11 malformed datagram (Length 15) then non-IPFIX version 11", [(a, struct.pack("!HHIII", 10, 15, 0, 0, 8)), (a, struct.pack("!HHIII", 11, 16, 0, 0, 8)), (a, b"\x00")])
    print("all counters:", {k: v for k, v in counters(mp).items() if not k.startswith(("process_", "output", "sink"))})
finally:
    col.send_signal(signal.SIGTERM); col.wait(timeout=10)
print("collector exit", col.returncode)
print(open(HERE / "e05_collector.log").read()[-1500:])
