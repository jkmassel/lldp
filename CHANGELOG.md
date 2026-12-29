# Changelog

Both crates share a version number and follow [Semantic Versioning](https://semver.org).

## Unreleased

- Examples for both crates, and one of `lldp-agent` beside smoltcp.
- Documentation: where you would use the crates, the errors of each function that can fail, the
  wire format, when a frame is due, when to call `link_up`, how to stop, and where the crates
  differ from the standard.
- Tests: captures from Wireshark and Zeek, and more of tcpdump's. CI compares the parser with
  tcpdump and exchanges frames with lldpd.

- Breaking: `Builder::capabilities` takes a list of `Supported::Enabled(…)` and
  `Supported::Disabled(…)` instead of two numbers, so a capability can't be enabled without being
  supported.
- Breaking: `Builder::finish` refuses a TLV that receivers would discard, with `InvalidTlv` or
  `BadLength`.

## 0.1.0 (2026-12-29)

The first version.

- `lldp-wire`: frames read and built; the basic, IEEE 802.1 and IEEE 802.3 TLVs decoded.
- `lldp-agent`: the neighbour table and transmit timing for one port.
