# Changelog

Both crates share a version number and follow [Semantic Versioning](https://semver.org).

## Unreleased

- Examples for both crates, and one of `lldp-agent` beside smoltcp. The crates are unchanged.

## 0.1.0 (2026-12-29)

The first version.

- `lldp-wire`: frames read and built; the basic, IEEE 802.1 and IEEE 802.3 TLVs decoded.
- `lldp-agent`: the neighbour table and transmit timing for one port.
