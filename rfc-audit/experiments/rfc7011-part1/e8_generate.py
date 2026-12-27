"""Exporter side (rustflow generate): what the emitted IPFIX messages hold,
read with a decoder written here from RFC 7011 section 3, not with rustflow."""
import socket, struct, subprocess, sys, time

BIN = "/home/meirelbaz/rustflow/target/debug/rustflow"

def capture(args, wait=3.0):
    sock = socket.socket(socket.AF_INET6 if "-6" in args else socket.AF_INET, socket.SOCK_DGRAM)
    args = [a for a in args if a != "-6"]
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.settimeout(0.5)
    started = time.time()
    proc = subprocess.run([BIN, "generate", "-H", "127.0.0.1", "-p", str(port), *args], capture_output=True, text=True, timeout=60)
    out = []
    while True:
        try:
            out.append((sock.recv(70000), time.time()))
        except socket.timeout:
            break
    return out, proc, started

def decode(payload):
    version, length, export_time, sequence, domain = struct.unpack("!HHIII", payload[:16])
    sets, at = [], 16
    while at < length:
        set_id, set_length = struct.unpack("!HH", payload[at:at + 4])
        sets.append((set_id, set_length, payload[at + 4:at + set_length]))
        at += set_length
    return dict(version=version, length=length, export_time=export_time, sequence=sequence, domain=domain, sets=sets, datagram=len(payload), end=at)

def template_records(body, options):
    at, out = 0, []
    while len(body) - at >= 4 and any(body[at:]):
        tid, count = struct.unpack("!HH", body[at:at + 4]); at += 4
        scope = None
        if options:
            (scope,) = struct.unpack("!H", body[at:at + 2]); at += 2
        fields = []
        for _ in range(count):
            ie, flen = struct.unpack("!HH", body[at:at + 4]); at += 4
            pen = None
            if ie & 0x8000:
                (pen,) = struct.unpack("!I", body[at:at + 4]); at += 4
            fields.append((ie & 0x7FFF, flen, pen))
        out.append((tid, count, scope, fields))
    return out, body[at:]

def report(label, args):
    datagrams, proc, started = capture(args)
    print(f"===== {label}: generate {' '.join(args)} -> exit {proc.returncode}, {len(datagrams)} datagrams")
    if proc.returncode:
        print("   stderr:", proc.stderr.strip()[:300])
    expected_sequence = 0
    record_lengths = {}
    for i, (payload, when) in enumerate(datagrams):
        m = decode(payload)
        problems = []
        if m["version"] != 10: problems.append("version")
        if m["length"] != m["datagram"] or m["end"] != m["length"]: problems.append(f"length {m['length']} datagram {m['datagram']} sets end {m['end']}")
        if abs(m["export_time"] - when) > 2: problems.append(f"export time {m['export_time']} vs now {when:.0f}")
        if m["sequence"] != expected_sequence: problems.append(f"sequence {m['sequence']} expected {expected_sequence}")
        desc = []
        for set_id, set_length, body in m["sets"]:
            if set_id in (2, 3):
                records, padding = template_records(body, set_id == 3)
                if any(padding): problems.append("non-zero template padding")
                if len(padding) >= 4: problems.append("template padding of 4 or more")
                for tid, count, scope, fields in records:
                    if tid < 256: problems.append(f"template id {tid}")
                    if set_id == 3 and not (0 < scope <= count): problems.append(f"scope count {scope}")
                    record_lengths[tid] = sum(f[1] for f in fields)
                desc.append(f"{'T' if set_id == 2 else 'OT'}(len {set_length}, pad {len(padding)}): {records}")
            elif set_id >= 256:
                size = record_lengths.get(set_id)
                n, pad = divmod(len(body), size) if size else (None, None)
                if size and any(body[n * size:]): problems.append("non-zero data padding")
                if n == 0: problems.append("Data Set without a record")
                if set_length % 4: problems.append(f"set length {set_length} not on a 4-octet boundary")
                expected_sequence = (expected_sequence + (n or 0)) & 0xFFFFFFFF
                desc.append(f"D{set_id}(len {set_length}, {n} records of {size}, pad {pad})")
            else:
                problems.append(f"set id {set_id}")
        if i < 4 or problems:
            print(f"  #{i} len {m['length']} seq {m['sequence']} domain {m['domain']}: {'; '.join(desc)[:700]}")
            if problems: print("     PROBLEMS:", problems)
    sizes = [len(p) for p, _ in datagrams]
    print(f"  largest datagram {max(sizes) if sizes else 0} octets; final expected sequence {expected_sequence}")

report("ipv4 defaults", ["-n", "5", "-r", "0", "--observation-domain-id", "7"])
report("ipv6", ["-n", "3", "-r", "0", "--src-cidr", "2001:db8:1::/48", "--dst-cidr", "2001:db8:2::/48"])
report("one flow per packet", ["-n", "3", "-r", "0", "-f", "1"])
report("no flows per packet", ["-n", "3", "-r", "0", "-f", "0"])
report("large", ["-n", "2", "-r", "0", "-f", "1000"])
report("too large", ["-n", "2", "-r", "0", "-f", "2000"])
report("template refresh", ["-n", "30", "-r", "10", "--template-interval", "1"])
