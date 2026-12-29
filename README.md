# LLDP for embedded Rust

Two crates for the Link Layer Discovery Protocol (IEEE 802.1AB), for firmware and anything else
without an operating system. Both are `no_std`, allocate nothing, contain no `unsafe`, and are
tested rule by rule against IEEE Std 802.1AB-2016.

- [`lldp-wire`](lldp-wire): reads and builds LLDP frames. No dependencies.
- [`lldp-agent`](lldp-agent): the rest of the protocol for one port: the table of neighbours, and
  when a frame of yours is due. You supply the network and the clock.

They were written for the firmware of a small network device.
Neither is on crates.io yet. Until then:

```toml
[dependencies]
lldp-wire = { git = "https://github.com/jkmassel/lldp" }
lldp-agent = { git = "https://github.com/jkmassel/lldp" }
```

Rust 1.88 or later.

## Tests

```sh
lldp-wire/tools/fetch_corpus.sh   # optional: tcpdump's and lldpd's test captures, which are not kept here
cargo test
```

[`lldp-wire/spec/README.md`](lldp-wire/spec/README.md) lists each rule of the standard, the test
for it, and what was not checked.

## Licence

MIT or Apache-2.0, at your choice. Unless you say otherwise, a contribution you submit is licensed
the same way.
