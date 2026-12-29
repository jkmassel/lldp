# lldp-wire

LLDP (IEEE 802.1AB) frames for firmware: a parser and a builder with no `std`, no allocation,
no dependencies, and no panics on any input.

Its companion, [`lldp-agent`](https://github.com/jkmassel/lldp/tree/main/lldp-agent), is the rest
of the protocol: the neighbour table, and when a frame is due.

## Example

```rust
use lldp_wire::{Builder, Neighbor};

// build a frame
let mac = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];
let mut buf = [0; 256];
let mut frame = Builder::new(&mut buf, mac);
frame.chassis_mac(mac).port_mac(mac).ttl(120).system_name(b"unit-1");
let len = frame.finish().unwrap();

// read one: here, the same
let n = Neighbor::parse(&buf[..len]).unwrap();
assert_eq!(n.system_name.as_bytes(), b"unit-1");
assert_eq!(n.chassis_id.as_bytes(), b"00:00:5e:00:53:01");
```

More in [`examples/`](https://github.com/jkmassel/lldp/tree/main/lldp-wire/examples): `parse` (a
received frame), `build` (a fuller announcement) and `tlvs` (each TLV in a frame).

## What's in it

- `Frame` / `Frame::tlvs()`: walk the raw TLVs of a received Ethernet frame; `Frame::validate()`
  applies the standard's rules (the three mandatory TLVs first, nothing running past the end).
- `RawTlv::decode()` / `Org::decode()`: typed views of the basic TLVs and of the IEEE 802.1
  (port VLAN, VLAN names) and 802.3 (MAC/PHY status, PoE, link aggregation, frame size) ones.
  Anything else is handed back undecoded.
- `Neighbor`: a fixed-size, owned digest of one frame: who is at the other end of the cable,
  which of its ports, which VLAN.
- `Builder`: write a frame into a buffer.
- The numbers the fields are coded in, by name. Fields that pick one of a set are enums
  (`ChassisIdSubtype`, `PortIdSubtype`, `AddressFamily`, `InterfaceNumbering`, `MauType`), each
  with an `Other(n)` so a received frame is read without loss. Bit sets (`capability`, `pmd`,
  `autoneg`, `protocol_vlan`, `mdi_power`) and TLV numbers (`kind`, `dot1`, `dot3`, `oui`) are
  constants.

## Tests

`cargo test` runs:

- `tests/spec.rs`: one test per rule of IEEE Std 802.1AB-2016 (and the 802.1/802.3 TLV annexes
  of 802.1Q-2022 and 802.3-2022), named by clause. What the crate accepts, refuses and sends follows it.
  [`spec/README.md`](https://github.com/jkmassel/lldp/blob/main/lldp-wire/spec/README.md) lists
  what was and wasn't checked; the standards themselves are not in the tree (`spec/.gitignore`).
- `tests/frames.rs`: specific frames and edge cases, including a Netgear M4250's and an eero
  router's frames (as captured, with the addresses and names in them made up).
- `tests/corpus.rs`: every truncation of every frame it has, and about 220,000 mutated variants,
  are fed through the parser, and each accepted frame is rebuilt with `Builder` and must digest
  the same. It always has the three frames above. `tools/fetch_corpus.sh` gets 24 more from
  tcpdump's and lldpd's tests, malformed ones their fuzzers found among them; these are not in the
  repository, and their decode is compared with a reviewed one. The tests say when they ran
  without them.
- the examples here and in the crate documentation.

`tools/compare_tcpdump.py` checks the digests against tcpdump's own decode of the
same pcaps, TLV by TLV (types, lengths, and the values both print). Run it after regenerating
them (`LLDP_BLESS=1 cargo test`); it needs `tcpdump` on the path.

`tools/fetch_corpus.sh` downloads tcpdump's and lldpd's captures, at the commits
`testdata/SOURCES.txt` names, with their licences (tcpdump: BSD-3-Clause, lldpd: ISC).

`cargo run -p lldp-wire --example lldp_dump [file ...]` prints the digest of any pcap or raw frame.

## Licence

MIT or Apache-2.0, at your choice.
