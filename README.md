# LLDP for Rust, with or without an operating system

[![CI](https://github.com/jkmassel/lldp/actions/workflows/ci.yml/badge.svg)](https://github.com/jkmassel/lldp/actions/workflows/ci.yml)

Two crates for the Link Layer Discovery Protocol (IEEE 802.1AB), which network devices use to tell
the device at the other end of the cable who they are. They were written for firmware (`no_std`, no
allocation, no `unsafe`) and work as well in an ordinary program. They are tied to no network stack:
frames go in and out as bytes.

- [`lldp-wire`](lldp-wire): reads and builds LLDP frames. No dependencies.
- [`lldp-agent`](lldp-agent): the rest of the protocol for one port: the table of neighbours, and
  when a frame of yours is due. You supply the network and the clock.

## Use

```toml
[dependencies]
lldp-wire = { git = "https://github.com/jkmassel/lldp", tag = "v0.1.0" }
lldp-agent = { git = "https://github.com/jkmassel/lldp", tag = "v0.1.0" }
```

To see which switch port you are plugged into:

```rust
use lldp_wire::Neighbor;

/// `frame` is a received Ethernet frame, from its destination address on.
fn print_neighbor(frame: &[u8]) {
    if let Ok(n) = Neighbor::parse(frame) {
        let text = |t| String::from_utf8_lossy(t).into_owned();
        println!("{} port {}, VLAN {}", text(n.system_name.as_bytes()), text(n.port_id.as_bytes()), n.port_vlan);
    }
}
```

More to run, each with `cargo run -p <crate> --example <name>`:

| Example | Shows |
| --- | --- |
| [`lldp-wire`: `parse`](lldp-wire/examples/parse.rs) | which switch and port a frame came from |
| [`lldp-wire`: `build`](lldp-wire/examples/build.rs) | the frame a small device announces itself with |
| [`lldp-wire`: `tlvs`](lldp-wire/examples/tlvs.rs) | every TLV in a frame: link speed, PoE, a vendor's own |
| [`lldp-agent`: `main_loop`](lldp-agent/examples/main_loop.rs) | hearing and announcing, from a device's main loop |
| [`examples/smoltcp`](examples/smoltcp/src/lib.rs) | the agent beside the smoltcp IP stack (`cargo run -p example-smoltcp`; Rust 1.91) |

`cargo doc --open` builds the full documentation.

## Status

Version 0.1: in use in the firmware of one small network device. The API may still change. Neither
crate is on crates.io yet. Rust 1.88 or later; raising that is a minor version. Changes are in
[CHANGELOG.md](CHANGELOG.md).

What it doesn't do:

- send or receive anything itself: there is no daemon here, and no socket code;
- LLDP-MED, DCBX and other vendors' TLVs, which are handed to you undecoded;
- the SNMP MIB, or operation with IEEE 802.1X;
- more than one port per `Agent`: run one for each.

## Tests

```sh
lldp-wire/tools/fetch_corpus.sh   # optional: tcpdump's and lldpd's test captures, which are not kept here
cargo test
```

The tests follow IEEE Std 802.1AB-2016 rule by rule.
[`lldp-wire/spec/README.md`](lldp-wire/spec/README.md) lists each rule, the test for it, and what
was not checked.

## Contributing

Issues and pull requests are welcome. Comments say what is true and why, not how it came about:
that goes in the commit message. CI runs the tests, `cargo fmt --check` and `cargo clippy`.
Please don't attach a capture of a network that isn't yours to share: LLDP frames carry device
names, addresses and often serial numbers. Report security problems as [SECURITY.md](SECURITY.md)
says.

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your choice. Unless you say otherwise, a
contribution you submit is licensed the same way.
