#!/usr/bin/env python3
"""Exchange frames with a real lldpd over a virtual Ethernet cable.

Checks that:
- lldpd reads the frame that examples/build.rs builds, and shows the values that are in it;
- lldpd reads the PoE type 3 request from the same example, with its extended fields;
- examples/lldp_dump.rs reads what lldpd sends as a switch that allows a request;
- lldpd reads the network policies (LLDP-MED) from the same example;
- examples/lldp_dump.rs reads the voice policies that lldpd sends as a switch;
- lldpd forgets the device when it gets the shutdown frame from the same example;
- examples/lldp_dump.rs reads the frame that lldpd sends.

Needs Linux, root, lldpd, tcpdump and iproute2, and that no other lldpd is running. Build the
examples first:

    cargo build -p lldp-wire --examples
    sudo python3 lldp-wire/tools/interop_lldpd.py [directory of the built examples]

Exit status 0 if every check passes."""
import json, pathlib, re, socket, subprocess, sys, tempfile, time

root = pathlib.Path(__file__).resolve().parents[2]
examples = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else root / "target/debug/examples"
OURS, THEIRS = "lldp-ours", "lldp-theirs"  # the two ends of the cable

def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout

def wait_for(what, get, seconds=15):
    """Call `get` until it returns something true, and return that."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if found := get(): return found
        time.sleep(0.2)
    sys.exit(f"FAILED: {what}: not seen in {seconds} s")

def neighbour():
    """What lldpd shows for our end, as text, or an empty string."""
    seen = json.loads(run("lldpcli", "-f", "json0", "show", "neighbors", "ports", THEIRS, "details"))
    return json.dumps(seen) if "unit-1" in json.dumps(seen) else ""

def lldpd_sends(what, wanted, *settings):
    """Give lldpd's port these settings, wait for a frame in which we read `wanted`, and return all
    that we read from it."""
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88CC)) as s, tempfile.NamedTemporaryFile() as file:
        s.bind((OURS, 0x88CC))
        s.settimeout(1)
        run("lldpcli", "configure", "ports", THEIRS, *settings)
        def read():
            try: frame = s.recv(2000)
            except TimeoutError: return ""
            pathlib.Path(file.name).write_bytes(frame)
            got = run(examples / "lldp_dump", file.name)
            return got if wanted in got else ""
        return wait_for(what, read, 40)  # it sends every 30 s at least

def switch_allows(requested, allocated):
    """What we read when lldpd is a type 2 switch that has seen a request. Both are in mW."""
    return lldpd_sends(
        f"lldpd allowing {allocated} mW", f"requested: {requested // 100}, allocated: {allocated // 100} ",
        "dot3", "power", "pse", "supported", "enabled", "powerpairs", "signal", "class", "class-4", "type", "2",
        "source", "primary", "priority", "high", "requested", str(requested), "allocated", str(allocated))

frames = {
    name: bytes.fromhex(data.replace(",", " "))
    for name, data in re.findall(r"^(\w+): \[(.*)\]$", run(examples / "build"), re.M)
}

run("ip", "link", "add", OURS, "type", "veth", "peer", "name", THEIRS)
daemon = None
try:
    for end in (OURS, THEIRS): run("ip", "link", "set", end, "up")
    with tempfile.TemporaryDirectory() as tmp:
        pathlib.Path(tmp).chmod(0o777)  # tcpdump gives up root before it writes
        pcap = pathlib.Path(tmp) / "lldpd.pcap"
        capture = subprocess.Popen(["tcpdump", "-i", OURS, "-Q", "in", "-c", "1", "-w", pcap, "ether proto 0x88cc"], stderr=subprocess.PIPE, text=True)
        for line in capture.stderr:
            if "listening on" in line: break
        daemon = subprocess.Popen(["lldpd", "-d", "-M", "4", "-I", THEIRS], stderr=subprocess.DEVNULL)
        wait_for("lldpd's control socket", lambda: subprocess.run(["lldpcli", "show", "chassis"], capture_output=True).returncode == 0)

        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as s:
            s.bind((OURS, 0))
            s.send(frames["announcement"])
            shown = wait_for("our announcement in lldpd", neighbour)
            for value in ("00:00:5e:00:53:01", "Example sensor, version 1.2.3", "192.0.2.53", "121", "100BaseTXFD", '"6500"', '"13000"'):
                if value not in shown: sys.exit(f"FAILED: lldpd doesn't show {value!r}: {shown}")
            print("ok: lldpd reads our announcement")

            s.send(frames["type3_request"])
            shown = wait_for("our type 3 request in lldpd", lambda: '"51000"' in (seen := neighbour()) and seen)
            # Not "power-type-ext": lldpd 1.0.19 doesn't shift that field, and shows type 3 as type 4.
            for value in ('"25500"', '"class 6"', '"single-signature PD or 2-pair only PSE"'):
                if value not in shown: sys.exit(f"FAILED: lldpd doesn't show {value!r}: {shown}")
            # The names lldpd has for a powered status of 1. The first is the standard's. 1.0.19 has the second.
            if not any(name in shown for name in ('"Powered single-signature PD"', '"2-pair powered PD"')):
                sys.exit(f"FAILED: lldpd doesn't show a powered status of 1: {shown}")
            print("ok: lldpd reads our type 3 request")

            for allocated in (13000, 22000):  # the request seen, then allowed
                got = switch_allows(22000, allocated)
                for value in ("power-via-mdi 0x07 1 5 ", "power_type: Type2Pse", "source: Primary", "priority: High"):
                    if value not in got: sys.exit(f"FAILED: we don't show {value!r}: {got}")
            print("ok: we read what lldpd allows as a switch")

            s.send(frames["policy_request"])
            shown = wait_for("our LLDP-MED request in lldpd", lambda: '"Streaming Video"' in (seen := neighbour()) and seen)
            for value in ('"Media Endpoint (Class II)"', '"apptype": "Voice"', '"vid": "100"', '"pcp": [{"value": "5"}]', '"dscp": [{"value": "46"}]'):
                if value not in shown: sys.exit(f"FAILED: lldpd doesn't show {value!r}: {shown}")
            print("ok: lldpd reads our network policies")

            for settings, wanted in (
                (("tagged", "vlan", "2730", "priority", "video", "dscp", "34"), "Voice=Tagged { vlan: VlanId(2730), priority: VlanPriority(4), dscp: Dscp(34) }"),
                (("tagged", "vlan", "0", "priority", "voice", "dscp", "46"), "Voice=PriorityTagged { priority: VlanPriority(5), dscp: Dscp(46) }"),
                (("dscp", "46"), "Voice=Untagged { dscp: Dscp(46) }"),
            ):
                got = lldpd_sends(f"lldpd's policy {settings}", wanted, "med", "policy", "application", "voice", *settings)
                if "med: Some(NetworkConnectivity)" not in got: sys.exit(f"FAILED: lldpd isn't a switch: {got}")
            print("ok: we read lldpd's network policies as a switch")

            s.send(frames["shutdown"])
            wait_for("lldpd forgetting us after the shutdown", lambda: not neighbour())
            print("ok: lldpd forgets us after our shutdown")

        capture.wait(timeout=60)
        got = run(examples / "lldp_dump", pcap)
        mac = pathlib.Path(f"/sys/class/net/{THEIRS}/address").read_text().strip()
        for value in (f"port={mac}", "ttl=120", f"name={socket.gethostname()}", f"port-description={THEIRS}", "  tlv 0 0 end"):
            if value not in got: sys.exit(f"FAILED: we don't show {value!r}: {got}")
        if "undecodable" in got or "tlv error" in got: sys.exit(f"FAILED: a TLV from lldpd didn't decode: {got}")
        print("ok: we read lldpd's announcement\n" + got)
finally:
    if daemon: daemon.terminate(); daemon.wait()
    run("ip", "link", "del", OURS)
