#!/usr/bin/env python3
"""Compare this crate's decode of the test corpus with tcpdump's.

First download the captures with tools/fetch_corpus.sh, then write this crate's decode of them to
testdata/expected.txt with `LLDP_BLESS=1 cargo test`. This script runs `tcpdump -n -e -vv -r` on
each pcap and checks, TLV by TLV, that both saw the same types and lengths, and the same values
for the fields both print. Where one decoder stops early on a malformed frame, the TLVs up to
that point must still agree. Needs tcpdump.
Exit status 0 if everything agrees."""
import pathlib, re, subprocess, sys

root = pathlib.Path(__file__).resolve().parent.parent / "testdata"

def ours():
    """{(file, packet number): [tlv line fields...]}"""
    out, key = {}, None
    for line in (root / "expected.txt").read_text().splitlines():
        m = re.match(r"== (\S+) #(\d+) ", line)
        if m: key = (m.group(1), int(m.group(2))); out[key] = []
        elif line.startswith("  tlv ") and not line.startswith("  tlv error"): out[key].append(line.split(" ", 5)[3:])
    return out

def theirs(pcap):
    """{packet number: [(type, length, [detail lines])...]} for the LLDP packets of one file"""
    text = subprocess.run(["tcpdump", "-r", str(pcap), "-n", "-e", "-vv"], capture_output=True, text=True, errors="replace").stdout
    out, n, cur = {}, 0, None
    for line in text.splitlines():
        if re.match(r"\d\d:\d\d:\d\d\.\d+ ", line):
            n += 1
            cur = out.setdefault(n, []) if "ethertype LLDP" in line else None
            continue
        if cur is None or not line.startswith("\t") or re.match(r"\t\s+0x[0-9a-f]{4}:", line): continue
        m = re.match(r"\t(\S.*?) TLV \((\d+)\), length (\d+)(?:: (.*))?$", line)
        if m: cur.append((int(m.group(2)), int(m.group(3)), [m.group(4) or ""]))
        elif cur: cur[-1][2].append(line.strip())
    return out

def plain(s):  # our escaped text with trailing NULs dropped, or None if it has other escapes
    while s.endswith("\\x00"): s = s[:-4]
    return None if "\\" in s else s

problems, frames, tlvs, values = [], 0, 0, 0
for (name, num), mine in sorted(ours().items()):
    path = root / name
    if path.suffix != ".pcap": continue
    td = theirs(path).get(num)
    if td is None: problems.append(f"{name} #{num}: tcpdump did not treat it as LLDP"); continue
    frames += 1
    where = f"{name} #{num}"
    if len(mine) != len(td): print(f"  note  {where}: we list {len(mine)} TLVs, tcpdump {len(td)} (one stopped early on malformed input); comparing the common part")
    for i, (m, t) in enumerate(zip(mine, td)):
        kind, length, rest = int(m[0]), int(m[1]), m[2].split(" ") if len(m) > 2 else []
        tlvs += 1
        if (kind, length) != (t[0], t[1]): problems.append(f"{where} TLV {i + 1}: we see type {kind} length {length}, tcpdump type {t[0]} length {t[1]}"); break
        detail = " | ".join(t[2])
        def check(what, want, got):
            global values
            values += 1
            if want != got: problems.append(f"{where} TLV {i + 1} {what}: we say {want!r}, tcpdump {got!r}")
        if rest[:1] == ["undecodable"]: continue
        if kind in (1, 2) and len(rest) >= 3:
            sub = re.search(r"Subtype .*?\((\d+)\): ?(.*?)(?: \||$)", detail)
            if sub:
                check("subtype", rest[1], sub.group(1))
                if "MAC address" in detail: check("MAC", rest[2], sub.group(2))
        elif kind == 3:
            ttl = re.search(r"TTL (\d+)s", detail)
            if ttl: check("TTL", rest[1], ttl.group(1))
        elif kind in (4, 5):
            text = plain(m[2].split(" ", 1)[1] if " " in m[2] else "")
            if text is not None and text.isprintable(): check("text", text, t[2][0])
        elif kind == 6:
            text = plain(m[2].split(" ", 1)[1] if " " in m[2] else "")
            if text is not None and text.isprintable() and len(t[2]) > 1: check("text", text, t[2][1])
        elif kind == 7 and len(rest) >= 3:
            caps = re.findall(r"Capabilities \[.*?\] \((0x[0-9a-f]{4})\)", detail)
            if len(caps) == 2: check("capabilities", rest[1:3], caps)
        elif kind == 8 and rest[1:2] == ["ipv4"]:
            ip = re.search(r"AFI IPv4 \(1\): (\S+)", detail)
            if ip: check("management address", rest[2], ip.group(1))
        elif kind == 127 and len(rest) >= 4:
            oui = re.search(r"\(0x([0-9a-f]{6})\)", t[2][0])
            if oui: check("OUI", rest[1], oui.group(1))
            sub = re.search(r"Subtype \((\d+)\)", detail)
            if sub: check("org subtype", rest[2], sub.group(1))
            if rest[3] == "port-vlan-id":
                v = re.search(r"\(PVID\): (\d+)", detail)
                if v: check("PVID", rest[4], v.group(1))
            elif rest[3] == "max-frame-size":
                v = re.search(r"MTU size (\d+)", detail)
                if v: check("max frame size", rest[4], v.group(1))
            elif rest[3] == "vlan-name":
                v = re.search(r"vlan id \(VID\): (\d+)", detail)
                if v: check("VLAN id", rest[4], v.group(1))
            elif rest[3] == "mac-phy":
                v = re.search(r"autonegotiation \[.*?\] \((0x[0-9a-f]{2})\).*capability \[.*?\] \((0x[0-9a-f]{4})\).*MAU type .*?\((0x[0-9a-f]{4})\)", detail)
                if v: check("MAC/PHY", rest[4:7], list(v.groups()))
            elif rest[3] == "link-aggregation":
                v = re.search(r"aggregation port ID (\d+)", detail)
                if v: check("aggregation port", rest[5], v.group(1))
print(f"{frames} frames, {tlvs} TLVs, {values} values compared with tcpdump: {len(problems)} disagreement(s)")
for p in problems: print("  DIFF  " + p)
sys.exit(1 if problems else 0)
