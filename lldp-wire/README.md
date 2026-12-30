# lldp-wire

A `no_std` parser and builder for LLDP (IEEE 802.1AB) frames. It doesn't allocate, has no
dependencies, and doesn't panic on any input.

Network devices send LLDP frames to tell the device at the other end of the cable who they are.
With this crate you can:

- find out which switch, port and VLAN a cable goes to;
- map a network, or check its cabling, from the frames you hear;
- build the frame that makes your own device show up by name in the switch's list of neighbours.

If your device should announce itself all the time and keep track of its neighbours, use
[`lldp-agent`](https://github.com/jkmassel/lldp/tree/main/lldp-agent) as well. It keeps the table
of neighbours and tells you when to send.

## Example

```rust
use lldp_wire::{Builder, Neighbor};

// build a frame
let mac = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];
let mut buf = [0; 256];
let mut frame = Builder::new(&mut buf, mac);
frame.chassis_mac(mac).port_mac(mac).ttl(120).system_name(b"unit-1");
let len = frame.finish().unwrap();

// read a frame: here, the same one
let n = Neighbor::parse(&buf[..len]).unwrap();
assert_eq!(n.system_name.as_bytes(), b"unit-1");
assert_eq!(n.chassis_id.as_bytes(), b"00:00:5e:00:53:01");
```

There are more in [`examples/`](https://github.com/jkmassel/lldp/tree/main/lldp-wire/examples).

## What's in it

An LLDP frame is a list of TLVs. A TLV is one field: its type, its length and its value.

- `Neighbor` is a summary of one frame: which device sent it, from which port, in which VLAN. It is
  a copy, so you can keep it after the frame is gone. Start here. It keeps all the text the standard
  allows, and takes about 1.4 KB. `Neighbor::<64>::from_frame_cut` keeps at most 64 bytes of each ID,
  name and description.
- `Frame::tlvs()` gives you every TLV in a frame, and `Frame::validate()` checks a frame against
  the standard's rules.
- `RawTlv::decode()` and `Org::decode()` turn a TLV into typed fields. They know the basic TLVs, the
  main IEEE 802.1 ones (such as port VLAN and VLAN names) and the main IEEE 802.3 ones (link speed,
  PoE, link aggregation, frame size). You get everything else as bytes.
- `Frame::network_policy()` reads the VLAN and priorities that a switch gives a phone or a video
  device for their traffic (LLDP-MED). `Neighbor` doesn't keep these.
- `Builder` writes a frame into a buffer. With `power_pd`, a device powered over the cable tells the
  switch how much power it needs.

## Tests

In the repository, `cargo test` checks each rule of the standard, frames from real devices, and
about 220,000 damaged copies of those frames. To test against other projects' captures too, first
download them with `tools/fetch_corpus.sh`.
[`spec/README.md`](https://github.com/jkmassel/lldp/blob/main/lldp-wire/spec/README.md) lists each
rule, the test for it, and what was not checked.

## Licence

MIT or Apache-2.0, at your choice.
