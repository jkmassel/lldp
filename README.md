# LLDP for Rust, with or without an operating system

[![CI](https://github.com/jkmassel/lldp/actions/workflows/ci.yml/badge.svg)](https://github.com/jkmassel/lldp/actions/workflows/ci.yml)

Network devices use the Link Layer Discovery Protocol (LLDP, IEEE 802.1AB) to tell the device at
the other end of the cable who they are. This repository has two crates for it:

- [`lldp-wire`](lldp-wire) reads and builds LLDP frames. It has no dependencies.
- [`lldp-agent`](lldp-agent) does the rest of the protocol for one port. It keeps a table of
  neighbours and tells you when to send a frame. You supply the network and the clock.

Both are `no_std`, don't allocate and have no `unsafe` code. They don't depend on a network stack:
frames go in and out as bytes. They work the same in a program on a server as on a
microcontroller.

## Where you would use them

Use `lldp-wire` alone to read frames, or to build one now and then:

- a tool that shows which switch, port and VLAN a cable goes to;
- a program that maps a network, or checks its cabling, from the frames it hears;
- a packet analyser, or tests for a device that speaks LLDP.

Add `lldp-agent` when a device should take part in LLDP itself:

- a sensor, camera, phone or access point that should show up by name in the switch's list of
  neighbours;
- a server or router that keeps track of what is connected to each of its ports;
- a camera or access point that asks the switch for more power over the cable (PoE);
- a phone or video device that learns from the switch which VLAN and priorities to use (LLDP-MED);
- a device that sets itself up according to the switch port or VLAN it is plugged into.

## Use

```toml
[dependencies]
lldp-wire = "0.2"
lldp-agent = "0.2"
```

If you use `lldp-agent`, you can leave out the `lldp-wire` line: the agent includes it as
`lldp_agent::lldp_wire`.

To see which switch port you are plugged into:

```rust
use lldp_wire::Neighbor;

/// `frame` is a whole Ethernet frame, starting at the destination address.
fn print_neighbor(frame: &[u8]) {
    if let Ok(n) = Neighbor::parse(frame) {
        let text = |t| String::from_utf8_lossy(t).into_owned();
        // `{:?}` escapes control characters: anyone can send any name
        println!("{:?} port {:?}", text(n.system_name.as_bytes()), text(n.port_id.as_bytes()));
        if let Some(vlan) = n.port_vlan {
            println!("VLAN {vlan}");
        }
    }
}
```

There are more examples. Run one with `cargo run -p <crate> --example <name>`:

| Example | Shows |
| --- | --- |
| [`lldp-wire`: `parse`](lldp-wire/examples/parse.rs) | which switch and port a frame came from |
| [`lldp-wire`: `build`](lldp-wire/examples/build.rs) | the frame a device announces itself with, and the one it sends before it stops |
| [`lldp-wire`: `tlvs`](lldp-wire/examples/tlvs.rs) | every field in a frame, including link speed and a vendor's own fields |
| [`lldp-wire`: `lldp_dump`](lldp-wire/examples/lldp_dump.rs) | the LLDP frames in a pcap file (add `-- file.pcap`) |
| [`lldp-agent`: `main_loop`](lldp-agent/examples/main_loop.rs) | receiving and sending, from a device's main loop |
| [`lldp-agent`: `poe`](lldp-agent/examples/poe.rs) | asking the switch for more power over the cable, and waiting for the answer |
| [`lldp-agent`: `voice_vlan`](lldp-agent/examples/voice_vlan.rs) | learning from the switch which VLAN and priorities to use for voice |
| [`examples/smoltcp`](examples/smoltcp/src/lib.rs) | the agent beside the smoltcp IP stack (`cargo run -p example-smoltcp`; needs Rust 1.91) |

`cargo doc --open` builds the full documentation.

## Status

This is version 0.2, and the API may still change. The crates need Rust 1.88 or later; raising that
minimum counts as a minor version change. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

What the crates don't do:

- send or receive anything themselves: there is no daemon and no socket code;
- decode DCBX, vendors' own fields, or LLDP-MED other than its capabilities and network policy: you
  get those as bytes;
- provide the SNMP MIB, or work with IEEE 802.1X;
- handle more than one port per `Agent`: use one for each port.

## Tests

```sh
lldp-wire/tools/fetch_corpus.sh   # optional: downloads captures from other projects' tests
cargo test
```

The tests follow IEEE Std 802.1AB-2016 rule by rule.
[`lldp-wire/spec/README.md`](lldp-wire/spec/README.md) lists each rule, the test for it, and what
was not checked. CI also checks the crates against other software:

- the parser reads captures from the tests of tcpdump, lldpd, Wireshark and Zeek, and about 220,000
  damaged copies of them. The captures are downloaded for the tests, and are not part of this
  repository or the crates: [`SOURCES.txt`](lldp-wire/testdata/SOURCES.txt) lists them and their
  licences;
- [`compare_tcpdump.py`](lldp-wire/tools/compare_tcpdump.py) compares what we read from those
  captures with what tcpdump reads;
- [`interop_lldpd.py`](lldp-wire/tools/interop_lldpd.py) exchanges frames with a running lldpd.

## Contributing

Issues and pull requests are welcome. Comments say what is true now and why. History goes in the
commit message.

Please don't attach a capture of a network that isn't yours to share: LLDP frames contain device
names, addresses and often serial numbers. To report a security problem, see
[SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your choice. Unless you say otherwise, a
contribution you submit is licensed the same way.
