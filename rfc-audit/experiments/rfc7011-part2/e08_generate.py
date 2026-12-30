"""8, 8.2, 8.4, 10.3.2, 10.3.3 on the exporting side: what `rustflow generate`
sends.  Datagrams received on a loopback socket, decoded by hand."""
import socket, struct, subprocess, sys, time
BIN = "/home/meirelbaz/rustflow/target/debug/rustflow"

def capture(args, wait=6.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0)); s.settimeout(0.5)
    port = s.getsockname()[1]
    p = subprocess.Popen([BIN, "generate", "-H", "127.0.0.1", "-p", str(port), *args], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    out, end = [], time.monotonic() + wait
    while time.monotonic() < end:
        try:
            data, src = s.recvfrom(70000)
            out.append((time.monotonic(), src, data))
        except socket.timeout:
            if p.poll() is not None: break
    if p.poll() is None: p.terminate()
    err = p.communicate(timeout=10)[1].decode()
    return out, p.returncode, err

def sets(msg):
    v, length, export, seq, dom = struct.unpack("!HHIII", msg[:16])
    body, out = msg[16:length], []
    while body:
        sid, slen = struct.unpack("!HH", body[:4])
        out.append((sid, slen, body[4:slen])); body = body[slen:]
    return (v, length, export, seq, dom), out

def describe(msgs, t0=None):
    t0 = t0 or msgs[0][0]
    for t, src, data in msgs:
        (v, length, export, seq, dom), ss = sets(data)
        kinds = []
        for sid, slen, body in ss:
            if sid == 2:
                tid, n = struct.unpack("!HH", body[:4]); kinds.append(f"template {tid} ({n} fields)")
            elif sid == 3:
                tid, n, sc = struct.unpack("!HHH", body[:6]); kinds.append(f"options template {tid} ({n} fields, {sc} scope)")
            else:
                kinds.append(f"data {sid} ({slen - 4} octets)")
        print(f"  +{t - t0:5.2f}s port {src[1]} udp {len(data):5d} octets, Length {length} v{v} seq {seq} dom {dom} export {export}: " + "; ".join(kinds))

print("A) -n 8 -f 10 -r 2 --template-interval 2s")
msgs, rc, err = capture(["-n", "8", "-f", "10", "-r", "2", "--template-interval", "2s"])
describe(msgs); print("  exit", rc, err.strip()[:200])
now = int(time.time())
print("  export times within 10 s of now:", all(abs(sets(d)[0][2] - now) < 10 for _, _, d in msgs))

for f in (29, 30, 100, 1400, 1500):
    msgs, rc, err = capture(["-n", "1", "-f", str(f), "-r", "0"], wait=3)
    sizes = [len(d) for _, _, d in msgs]
    print(f"B) -f {f}: datagram sizes {sizes}, exit {rc} {err.strip()[:160]}")
