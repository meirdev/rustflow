"""Shared helpers for the RFC 7011 part 2 experiments."""
import dataclasses, json, subprocess, sys
from pathlib import Path

sys.path.insert(0, "/home/meirelbaz/rustflow/tests/conformance")
from wire import Datagram, write_pcap, u8, u16, u32  # noqa: E402
from values import U, IP, HEX, STR, record  # noqa: E402
import ipfix as X  # noqa: E402

HERE = Path(__file__).parent
BIN = "/home/meirelbaz/rustflow/target/debug/rustflow"


def run(name, packets, fmt="raw", query="", extra=(), env=None):
    """Writes the capture and returns (stdout lines as JSON, stderr)."""
    datagrams = [p[0] if isinstance(p, tuple) else p for p in packets]
    pcap = HERE / f"{name}.pcap"
    write_pcap(pcap, datagrams)
    import os
    e = dict(os.environ)
    e.update(env or {})
    out = subprocess.run(
        [BIN, "collect", "-I", f"netflow+pcap://{pcap}{query}", "-f", fmt, *extra],
        capture_output=True, text=True, env=e,
    )
    lines = [json.loads(line) for line in out.stdout.splitlines() if line.strip()]
    return lines, out.stderr


def brief(packet):
    """One line per set of a raw packet."""
    p = packet["packet"]
    out = [f"seq={p['sequence_number']} dom={p['observation_domain_id']}"]
    for s in p["sets"]:
        t = s["type"]
        if t in ("data", "options_data"):
            out.append(f"  {t} {s['template_id']}: {s['records']}")
        elif t == "undecoded":
            out.append(f"  undecoded {s['set_id']}: {s['body']}")
        elif t in ("templates", "options_templates"):
            out.append(f"  {t}: {[(r['template_id'], len(r.get('fields', r.get('scope_fields', [])) ) + len(r.get('option_fields', []))) for r in s['templates']]}")
        else:
            out.append(f"  {s}")
    return "\n".join(out)


def show(name, packets, **kw):
    lines, err = run(name, packets, **kw)
    print(f"== {name}: {len(lines)} packets out of {len(packets)} datagrams")
    for l in lines:
        print(brief(l) if "packet" in l else l)
    if err.strip():
        print("stderr:", err.strip()[:600])
    return lines
