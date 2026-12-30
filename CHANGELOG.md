# Changelog

Both crates share a version number and follow [Semantic Versioning](https://semver.org).

## 0.3.0 (unreleased)

- `Builder::power_pd` writes the request of a device powered over the cable (PoE), and
  `power_pd_extended` adds the fields for types 3 and 4. `DllPower::grants` tells whether the switch
  has allowed it.
- `Neighbor::power` holds the power asked for and allowed. When it changes, the agent reports
  `Updated`. `Neighbor::power_ext` tells whether the sender is type 3 or 4. Each neighbour takes 8
  more bytes of RAM.
- Breaking: `OrgTlv::PowerViaMdi` has `dll` and `ext` instead of the undecoded bytes, `more`. Those
  bytes are still in `Org::data`, after the first three.
- `Frame::network_policy` reads which VLAN and priorities a switch wants for voice or video
  (LLDP-MED), and `Builder::med` asks for them. `Neighbor` doesn't keep them, so a change of policy
  alone is reported as `Refreshed`.
- `Config::fast_start_on_link_up` sends four frames in quick succession when the link comes up, as
  LLDP-MED requires of endpoints. Breaking: a `Config` written out in full needs the new field.
- A new example, `voice_vlan`: a phone learns its VLAN from the switch.
- A new example, `poe`: a device asks for more power and waits for the answer.

## 0.2.1 (2026-12-29)

The first version on crates.io. The code of the crates is the same as in 0.2.0.

- The examples are safer to copy: a bad frame doesn't cause a panic, names from the network are
  escaped before they are printed, and `main_loop` shows a full send queue, a changed name and a
  clean stop.

## 0.2.0 (2026-12-29)

- Breaking: `Builder::capabilities` takes a list of `Supported::Enabled(…)` and
  `Supported::Disabled(…)` instead of two numbers, so a capability can't be enabled without being
  supported.
- Breaking: `Builder::chassis_id` and `port_id` take a `ChassisId` or `PortId`, such as
  `ChassisId::Mac(mac)`. These are now enums that hold the value, and decoded frames use them too.
- Breaking: `Builder::mac_phy` takes an `AutoNeg` instead of two bools, and `port_vlan_id` takes a
  `VlanId`. `no_port_vlan_id` says that the port has none.
- Breaking: `Neighbor::port_vlan`, `management_ip` and `max_frame_size`, and the agent's
  `Entry::port_vlan`, are `Option`s instead of using 0 for "not known".
- Breaking: `Agent::poll` takes a `Link` instead of a bool. Where you passed `false` because the link
  is down, pass `Link::Down`. Where only the send queue was full, pass `Link::Busy`: `Down` followed
  by `Up` clears the table. `poll` sees the link come up by itself, so `link_up` is needed only if
  the link can go down and up between two polls. If you call `link_up` each time the link comes up,
  `Link::Busy` does what `false` did.
- Breaking: `Config` has a new field, `mode`, to only send or only receive. `Received` has two new
  variants, `NotReceiving` and `OwnFrame`.
- `Agent::set_own_id` makes the agent ignore your own frames when a loop sends them back.
  `MsapId` and `Neighbor::msap_id` compare a neighbour with your own IDs.
- `Builder::management_ipv6` writes an IPv6 management address.
- `Builder::shutdown` writes the frame a device sends before it stops.
- Breaking: `Builder::finish` refuses a TLV that receivers would discard, with `InvalidTlv` or
  `BadLength`. `finish_without_checks` builds such a frame on purpose, for tests.
- Breaking: `Neighbor` and `Agent` keep all the text a neighbour sends, up to 255 bytes for each ID,
  name and description, instead of 40, 48 or 96. An `Agent<8>` takes 11 KB of RAM instead of 3 KB.
  To keep less, set a limit: `Agent<8, 64>`, or `Neighbor::<64>::from_frame_cut`. `MAX_TEXT_LEN`
  replaces `ID_LEN`, `NAME_LEN` and `DESCRIPTION_LEN`.
- Less code, and frames are built faster. On a Cortex-M0 at `opt-level = "s"`, a program that
  receives, polls and builds takes 6.8 KB of flash instead of 7.4 KB.
- Examples for both crates, and one of `lldp-agent` beside smoltcp.
- Documentation: where you would use the crates, the errors of each function that can fail, the
  wire format, when a frame is due, how to stop, and where the crates differ from
  the standard.
- Tests: captures from Wireshark and Zeek, and more of tcpdump's. CI compares the parser with
  tcpdump and exchanges frames with lldpd.

## 0.1.0 (2026-12-29)

The first version.

- `lldp-wire`: frames read and built; the basic, IEEE 802.1 and IEEE 802.3 TLVs decoded.
- `lldp-agent`: the neighbour table and transmit timing for one port.
