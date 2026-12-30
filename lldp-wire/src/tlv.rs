//! Typed views of the TLVs this crate understands.
use crate::{
    AddressFamily, ChassisIdSubtype, DllPower, Error, InterfaceNumbering, MauType, PortIdSubtype,
    PowerExt, RawTlv, dot1, dot3, kind, oui, protocol_vlan,
};

/// Which device sent a frame (Chassis ID, Table 8-2).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ChassisId<'a> {
    /// `entPhysicalAlias` of a chassis.
    Component(&'a [u8]),
    /// `ifAlias`.
    InterfaceAlias(&'a [u8]),
    /// `entPhysicalAlias` of a port or backplane.
    PortComponent(&'a [u8]),
    /// `ifName`, such as `eth0`.
    InterfaceName(&'a [u8]),
    /// Whatever the sender chose.
    Local(&'a [u8]),
    /// A MAC address.
    Mac([u8; 6]),
    /// An IPv4 address.
    Ipv4([u8; 4]),
    /// An IPv6 address.
    Ipv6([u8; 16]),
    /// Anything else, as it is in the frame: a subtype without a name here, another kind of network
    /// address (its family number first), or an address of the wrong length.
    Other {
        /// What kind of identifier it is.
        subtype: ChassisIdSubtype,
        /// The identifier, without its subtype.
        value: &'a [u8],
    },
}
impl<'a> ChassisId<'a> {
    /// What kind of identifier it is.
    pub fn subtype(&self) -> ChassisIdSubtype {
        match *self {
            Self::Component(_) => ChassisIdSubtype::ChassisComponent,
            Self::InterfaceAlias(_) => ChassisIdSubtype::InterfaceAlias,
            Self::PortComponent(_) => ChassisIdSubtype::PortComponent,
            Self::InterfaceName(_) => ChassisIdSubtype::InterfaceName,
            Self::Local(_) => ChassisIdSubtype::LocallyAssigned,
            Self::Mac(_) => ChassisIdSubtype::MacAddress,
            Self::Ipv4(_) | Self::Ipv6(_) => ChassisIdSubtype::NetworkAddress,
            Self::Other { subtype, .. } => subtype,
        }
    }
    /// An ID from its subtype and bytes, as they are in a frame. This picks the variant that fits, so
    /// a MAC address of 6 bytes becomes `Mac`. To get the bytes back from a received frame, use
    /// [`RawTlv::value`]: the subtype comes first, then the ID.
    pub fn new(subtype: ChassisIdSubtype, value: &'a [u8]) -> Self {
        let other = Self::Other { subtype, value };
        match subtype {
            ChassisIdSubtype::ChassisComponent => Self::Component(value),
            ChassisIdSubtype::InterfaceAlias => Self::InterfaceAlias(value),
            ChassisIdSubtype::PortComponent => Self::PortComponent(value),
            ChassisIdSubtype::InterfaceName => Self::InterfaceName(value),
            ChassisIdSubtype::LocallyAssigned => Self::Local(value),
            ChassisIdSubtype::MacAddress => value.try_into().map_or(other, Self::Mac),
            ChassisIdSubtype::NetworkAddress => match network_address(value) {
                Some(Network::V4(ip)) => Self::Ipv4(ip),
                Some(Network::V6(ip)) => Self::Ipv6(ip),
                None => other,
            },
            ChassisIdSubtype::Other(_) => other,
        }
    }
    /// What goes in the frame after the subtype: a network address's family, and the rest.
    pub(crate) fn parts(&self) -> (&'static [u8], &[u8]) {
        match self {
            Self::Component(value)
            | Self::InterfaceAlias(value)
            | Self::PortComponent(value)
            | Self::InterfaceName(value)
            | Self::Local(value)
            | Self::Other { value, .. } => (&[], value),
            Self::Mac(mac) => (&[], mac),
            Self::Ipv4(ip) => (&[1], ip),
            Self::Ipv6(ip) => (&[2], ip),
        }
    }
}

/// Which of the device's ports a frame was sent from (Port ID, Table 8-3).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PortId<'a> {
    /// `ifAlias`.
    InterfaceAlias(&'a [u8]),
    /// `entPhysicalAlias` of a port or backplane.
    PortComponent(&'a [u8]),
    /// `ifName`, such as `eth0`.
    InterfaceName(&'a [u8]),
    /// A DHCP relay agent's circuit ID, as in RFC 3046.
    AgentCircuitId(&'a [u8]),
    /// Whatever the sender chose.
    Local(&'a [u8]),
    /// A MAC address.
    Mac([u8; 6]),
    /// An IPv4 address.
    Ipv4([u8; 4]),
    /// An IPv6 address.
    Ipv6([u8; 16]),
    /// Anything else, as it is in the frame: a subtype without a name here, another kind of network
    /// address (its family number first), or an address of the wrong length.
    Other {
        /// What kind of identifier it is.
        subtype: PortIdSubtype,
        /// The identifier, without its subtype.
        value: &'a [u8],
    },
}
impl<'a> PortId<'a> {
    /// What kind of identifier it is.
    pub fn subtype(&self) -> PortIdSubtype {
        match *self {
            Self::InterfaceAlias(_) => PortIdSubtype::InterfaceAlias,
            Self::PortComponent(_) => PortIdSubtype::PortComponent,
            Self::InterfaceName(_) => PortIdSubtype::InterfaceName,
            Self::AgentCircuitId(_) => PortIdSubtype::AgentCircuitId,
            Self::Local(_) => PortIdSubtype::LocallyAssigned,
            Self::Mac(_) => PortIdSubtype::MacAddress,
            Self::Ipv4(_) | Self::Ipv6(_) => PortIdSubtype::NetworkAddress,
            Self::Other { subtype, .. } => subtype,
        }
    }
    /// An ID from its subtype and bytes, as they are in a frame. This picks the variant that fits, so
    /// a MAC address of 6 bytes becomes `Mac`. To get the bytes back from a received frame, use
    /// [`RawTlv::value`]: the subtype comes first, then the ID.
    pub fn new(subtype: PortIdSubtype, value: &'a [u8]) -> Self {
        let other = Self::Other { subtype, value };
        match subtype {
            PortIdSubtype::InterfaceAlias => Self::InterfaceAlias(value),
            PortIdSubtype::PortComponent => Self::PortComponent(value),
            PortIdSubtype::InterfaceName => Self::InterfaceName(value),
            PortIdSubtype::AgentCircuitId => Self::AgentCircuitId(value),
            PortIdSubtype::LocallyAssigned => Self::Local(value),
            PortIdSubtype::MacAddress => value.try_into().map_or(other, Self::Mac),
            PortIdSubtype::NetworkAddress => match network_address(value) {
                Some(Network::V4(ip)) => Self::Ipv4(ip),
                Some(Network::V6(ip)) => Self::Ipv6(ip),
                None => other,
            },
            PortIdSubtype::Other(_) => other,
        }
    }
    /// What goes in the frame after the subtype: a network address's family, and the rest.
    pub(crate) fn parts(&self) -> (&'static [u8], &[u8]) {
        match self {
            Self::InterfaceAlias(value)
            | Self::PortComponent(value)
            | Self::InterfaceName(value)
            | Self::AgentCircuitId(value)
            | Self::Local(value)
            | Self::Other { value, .. } => (&[], value),
            Self::Mac(mac) => (&[], mac),
            Self::Ipv4(ip) => (&[1], ip),
            Self::Ipv6(ip) => (&[2], ip),
        }
    }
}

enum Network {
    V4([u8; 4]),
    V6([u8; 16]),
}
/// A network address in an ID: its family number, then the address.
fn network_address(value: &[u8]) -> Option<Network> {
    let (&family, address) = value.split_first()?;
    match AddressFamily::from_number(family) {
        AddressFamily::Ipv4 => address.try_into().ok().map(Network::V4),
        AddressFamily::Ipv6 => address.try_into().ok().map(Network::V6),
        _ => None,
    }
}

/// A Management Address TLV.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct ManagementAddress<'a> {
    /// What kind of address it is.
    pub family: AddressFamily,
    /// The address, without its family.
    pub address: &'a [u8],
    /// What kind of number `interface_number` is.
    pub interface_numbering: InterfaceNumbering,
    /// The interface that has the address.
    pub interface_number: u32,
    /// An object identifier for the hardware or protocol behind the address; often empty.
    pub oid: &'a [u8],
}
impl ManagementAddress<'_> {
    /// The address, if it is an IPv4 one.
    pub fn ipv4(&self) -> Option<[u8; 4]> {
        if self.family == AddressFamily::Ipv4 && self.address.len() == 4 {
            Some([
                self.address[0],
                self.address[1],
                self.address[2],
                self.address[3],
            ])
        } else {
            None
        }
    }
}

/// An organisationally specific TLV, undecoded.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Org<'a> {
    /// Whose TLV it is: see [`oui`].
    pub oui: [u8; 3],
    /// Which of that organisation's TLVs it is.
    pub subtype: u8,
    /// What follows the subtype.
    pub data: &'a [u8],
}

/// The organisationally specific TLVs this crate decodes.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum OrgTlv<'a> {
    /// IEEE 802.1 subtype 1: the port's untagged VLAN (0 = the port has none).
    PortVlanId(u16),
    /// IEEE 802.1 subtype 2 (802.1Q-2022 D.2.2). `flags` are bits from [`crate::protocol_vlan`].
    PortAndProtocolVlanId {
        /// Whether such VLANs are supported and enabled.
        flags: u8,
        /// The VLAN; 0 = none.
        vlan: u16,
    },
    /// IEEE 802.1 subtype 4: the first octets of a protocol's frames, enough to recognise it
    /// (spanning tree, LACP, ...).
    ProtocolIdentity(&'a [u8]),
    /// IEEE 802.1 subtype 3: a VLAN the port is a member of, with its name (0 to 32 octets).
    VlanName {
        /// The VLAN.
        vlan: u16,
        /// Its name.
        name: &'a [u8],
    },
    /// IEEE 802.1 subtype 5: a CRC-32 over the port's VLAN usage table, for spotting two ends
    /// of a link that disagree about it.
    VidUsageDigest(u32),
    /// IEEE 802.1 subtype 6: the VLAN the sender's management address is in (0 = none set).
    ManagementVid(u16),
    /// IEEE 802.3 subtype 1. The link's speed and duplex.
    MacPhy {
        /// Bits from [`crate::autoneg`].
        autoneg: u8,
        /// What is advertised: bits from [`crate::pmd`].
        pmd_caps: u16,
        /// The mode in use.
        mau_type: MauType,
    },
    /// IEEE 802.3 subtype 2 (PoE).
    PowerViaMdi {
        /// Bits from [`crate::mdi_power`].
        support: u8,
        /// Which pairs carry the power, as sent.
        power_pair: u8,
        /// The power class, as sent.
        class: u8,
        /// How much power is asked for and allowed, if the sender says. 802.3at added this.
        dll: Option<DllPower>,
        /// The fields for PoE types 3 and 4, if there are any. 802.3bt added these.
        ext: Option<PowerExt<'a>>,
    },
    /// Link Aggregation: IEEE 802.1 subtype 7, or the deprecated IEEE 802.3 subtype 3.
    LinkAggregation {
        /// Bit 0 = capable of it, bit 1 = in an aggregation.
        status: u8,
        /// The aggregated port's identifier.
        port_id: u32,
    },
    /// IEEE 802.3 subtype 4.
    MaxFrameSize(u16),
    /// Not decoded: a subtype this crate doesn't know, one too short for its fields, or one the
    /// standard calls in error (a protocol VLAN that is enabled but not supported, or numbered
    /// above 4094, or a VLAN name over 32 octets).
    Other,
}

/// A decoded TLV.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Tlv<'a> {
    /// End Of LLDPDU.
    End,
    /// Which device sent the frame.
    ChassisId(ChassisId<'a>),
    /// Which of its ports it was sent from.
    PortId(PortId<'a>),
    /// Seconds the information is good for; 0 = the sender is stopping.
    Ttl(u16),
    /// The port's description, as sent.
    PortDescription(&'a [u8]),
    /// The device's name, as sent.
    SystemName(&'a [u8]),
    /// The device's description, as sent.
    SystemDescription(&'a [u8]),
    /// Bit masks from [`crate::capability`].
    Capabilities {
        /// What the device can do.
        supported: u16,
        /// Which of those are enabled.
        enabled: u16,
    },
    /// An address to manage the device at.
    ManagementAddress(ManagementAddress<'a>),
    /// An organisationally specific TLV, for [`Org::decode`].
    Org(Org<'a>),
    /// A type number the standard reserves (9 to 126).
    Unknown(RawTlv<'a>),
}

// Read a big-endian number at offset `at`, or return 0 if the value is too short. Every caller
// checks the length first, so only the tests see that 0.
fn be16(b: &[u8], at: usize) -> u16 {
    b.get(at..)
        .and_then(|rest| rest.first_chunk())
        .map_or(0, |two| u16::from_be_bytes(*two))
}
fn be32(b: &[u8], at: usize) -> u32 {
    b.get(at..)
        .and_then(|rest| rest.first_chunk())
        .map_or(0, |four| u32::from_be_bytes(*four))
}

impl<'a> RawTlv<'a> {
    /// Decode the TLV into its fields.
    ///
    /// # Errors
    ///
    /// See [`Error`] for what each means for the rest of the frame.
    ///
    /// - [`Error::BadTlv`]: too short for its fields, or a chassis ID, port ID or management
    ///   address of a length the standard doesn't allow.
    /// - [`Error::InvalidTlv`]: contradicts itself, or is longer than its format allows.
    /// - [`Error::BadLength`]: a Management Address TLV with octets left over.
    pub fn decode(&self) -> Result<Tlv<'a>, Error> {
        let v = self.value;
        let bad = Err(Error::BadTlv(self.kind));
        Ok(match self.kind {
            kind::CHASSIS_ID => {
                if !(2..=256).contains(&v.len()) {
                    return bad;
                }
                Tlv::ChassisId(ChassisId::new(ChassisIdSubtype::from_number(v[0]), &v[1..]))
            }
            kind::PORT_ID => {
                if !(2..=256).contains(&v.len()) {
                    return bad;
                }
                Tlv::PortId(PortId::new(PortIdSubtype::from_number(v[0]), &v[1..]))
            }
            kind::TTL => {
                if v.len() < 2 {
                    return bad;
                }
                Tlv::Ttl(be16(v, 0))
            }
            _ => return self.decode_optional(),
        })
    }

    /// Decode a TLV that isn't one of the first three. Apart from [`RawTlv::decode`], so that a
    /// program that needs only this doesn't carry the code for the IDs' many forms.
    pub(crate) fn decode_optional(&self) -> Result<Tlv<'a>, Error> {
        let v = self.value;
        let bad = Err(Error::BadTlv(self.kind));
        let invalid = Err(Error::InvalidTlv(self.kind));
        Ok(match self.kind {
            kind::END => Tlv::End,
            kind::PORT_DESCRIPTION | kind::SYSTEM_NAME | kind::SYSTEM_DESCRIPTION
                if v.len() > 255 =>
            {
                return invalid;
            }
            kind::PORT_DESCRIPTION => Tlv::PortDescription(v),
            kind::SYSTEM_NAME => Tlv::SystemName(v),
            kind::SYSTEM_DESCRIPTION => Tlv::SystemDescription(v),
            kind::CAPABILITIES => {
                if v.len() < 4 {
                    return bad;
                }
                let (supported, enabled) = (be16(v, 0), be16(v, 2));
                // 8.5.8.3: a capability can't be enabled without being present
                if v.len() > 4 || enabled & !supported != 0 {
                    return invalid;
                }
                Tlv::Capabilities { supported, enabled }
            }
            kind::MANAGEMENT_ADDRESS => {
                // address string length (family + address), family, address,
                // interface numbering subtype, interface number, OID length, OID
                let [alen, string_and_rest @ ..] = v else {
                    return bad;
                };
                if !(2..=32).contains(alen) {
                    return bad;
                }
                let Some(([family, address @ ..], rest)) =
                    string_and_rest.split_at_checked(*alen as usize)
                else {
                    return bad;
                };
                let [numbering, n0, n1, n2, n3, olen, oid @ ..] = rest else {
                    return bad;
                };
                if oid.len() < *olen as usize {
                    return bad;
                }
                if oid.len() > *olen as usize {
                    return Err(Error::BadLength(self.kind));
                } // 8.5.9.9 f)
                if *olen > 128 {
                    return invalid;
                }
                Tlv::ManagementAddress(ManagementAddress {
                    family: AddressFamily::from_number(*family),
                    address,
                    interface_numbering: InterfaceNumbering::from_number(*numbering),
                    interface_number: u32::from_be_bytes([*n0, *n1, *n2, *n3]),
                    oid,
                })
            }
            kind::ORG => {
                if v.len() < 4 {
                    return bad;
                }
                Tlv::Org(Org {
                    oui: [v[0], v[1], v[2]],
                    subtype: v[3],
                    data: &v[4..],
                })
            }
            _ => Tlv::Unknown(*self),
        })
    }
}

impl<'a> Org<'a> {
    /// Decode the TLV into its fields, or return [`OrgTlv::Other`] if this crate can't.
    pub fn decode(&self) -> OrgTlv<'a> {
        let d = self.data;
        match (self.oui, self.subtype) {
            (oui::IEEE_8021, dot1::PORT_VLAN_ID) if d.len() >= 2 => OrgTlv::PortVlanId(be16(d, 0)),
            // 802.1Q-2022 D.2.2.3: enabled without supported, or a VLAN above 4094, is an error
            (oui::IEEE_8021, dot1::PORT_AND_PROTOCOL_VLAN_ID) if d.len() >= 3 => {
                let (flags, vlan) = (d[0], be16(d, 1));
                let enabled_only = flags & (protocol_vlan::SUPPORTED | protocol_vlan::ENABLED)
                    == protocol_vlan::ENABLED;
                if enabled_only || vlan > 4094 {
                    OrgTlv::Other
                } else {
                    OrgTlv::PortAndProtocolVlanId { flags, vlan }
                }
            }
            // (as `>= 1 + n`, not `> n`: the same, but this way the compiler sees the slice fits)
            #[allow(clippy::int_plus_one)]
            (oui::IEEE_8021, dot1::PROTOCOL_IDENTITY)
                if !d.is_empty() && d.len() >= 1 + d[0] as usize =>
            {
                OrgTlv::ProtocolIdentity(&d[1..1 + d[0] as usize])
            }
            // a name longer than the 32 octets the format allows puts the TLV in error
            (oui::IEEE_8021, dot1::VLAN_NAME)
                if d.len() >= 3 && d[2] <= 32 && d.len() >= 3 + d[2] as usize =>
            {
                OrgTlv::VlanName {
                    vlan: be16(d, 0),
                    name: &d[3..3 + d[2] as usize],
                }
            }
            (oui::IEEE_8021, dot1::VID_USAGE_DIGEST) if d.len() >= 4 => {
                OrgTlv::VidUsageDigest(be32(d, 0))
            }
            (oui::IEEE_8021, dot1::MANAGEMENT_VID) if d.len() >= 2 => {
                OrgTlv::ManagementVid(be16(d, 0))
            }
            (oui::IEEE_8023, dot3::MAC_PHY) if d.len() >= 5 => OrgTlv::MacPhy {
                autoneg: d[0],
                pmd_caps: be16(d, 1),
                mau_type: MauType::from_number(be16(d, 3)),
            },
            (oui::IEEE_8023, dot3::POWER_VIA_MDI) if d.len() >= 3 => OrgTlv::PowerViaMdi {
                support: d[0],
                power_pair: d[1],
                class: d[2],
                dll: DllPower::decode(&d[3..]),
                ext: d.get(8..).and_then(PowerExt::decode),
            },
            (oui::IEEE_8023, dot3::LINK_AGGREGATION) | (oui::IEEE_8021, dot1::LINK_AGGREGATION)
                if d.len() >= 5 =>
            {
                OrgTlv::LinkAggregation {
                    status: d[0],
                    port_id: be32(d, 1),
                }
            }
            (oui::IEEE_8023, dot3::MAX_FRAME_SIZE) if d.len() >= 2 => {
                OrgTlv::MaxFrameSize(be16(d, 0))
            }
            _ => OrgTlv::Other,
        }
    }

    /// Whether the standard calls this TLV in error, so that a receiver discards it (802.1Q-2022
    /// D.2.2.3 and Figure D-3). One that is too short is not counted here: see
    /// [`Org::is_too_short`].
    pub(crate) fn is_in_error(&self) -> bool {
        self.oui == oui::IEEE_8021
            && matches!(
                self.subtype,
                dot1::PORT_AND_PROTOCOL_VLAN_ID | dot1::VLAN_NAME
            )
            && !self.is_too_short()
            && self.decode() == OrgTlv::Other
    }

    /// Is this one of the TLVs this crate knows, but too short to hold its fields? A received
    /// frame carrying one is invalid as a whole (9.2.7.7.2 b).
    pub fn is_too_short(&self) -> bool {
        let d = self.data;
        let need = match (self.oui, self.subtype) {
            (oui::IEEE_8021, dot1::PORT_VLAN_ID)
            | (oui::IEEE_8021, dot1::MANAGEMENT_VID)
            | (oui::IEEE_8023, dot3::MAX_FRAME_SIZE) => 2,
            (oui::IEEE_8021, dot1::VID_USAGE_DIGEST) => 4,
            (oui::IEEE_8021, dot1::PORT_AND_PROTOCOL_VLAN_ID)
            | (oui::IEEE_8023, dot3::POWER_VIA_MDI) => 3,
            (oui::IEEE_8021, dot1::VLAN_NAME) => {
                if d.len() >= 3 {
                    3 + d[2] as usize
                } else {
                    3
                }
            }
            (oui::IEEE_8021, dot1::PROTOCOL_IDENTITY) => {
                if d.is_empty() {
                    1
                } else {
                    1 + d[0] as usize
                }
            }
            (oui::IEEE_8023, dot3::MAC_PHY)
            | (oui::IEEE_8023, dot3::LINK_AGGREGATION)
            | (oui::IEEE_8021, dot1::LINK_AGGREGATION) => 5,
            _ => 0,
        };
        d.len() < need
    }
}

#[cfg(test)]
mod tests {
    use super::{be16, be32};

    /// Read at every offset in and just past a few bytes: a read that doesn't fit gives zero.
    #[test]
    fn a_read_past_the_end_gives_zero() {
        let b = [0x11u8, 0x22, 0x33, 0x44, 0x55];
        for at in [0, 1, 2, 3, 4, 5, 6, usize::MAX - 1, usize::MAX] {
            assert_eq!(
                be16(&b, at),
                if at < 4 {
                    u16::from_be_bytes([b[at], b[at + 1]])
                } else {
                    0
                },
                "be16({at})"
            );
            assert_eq!(
                be32(&b, at),
                if at < 2 {
                    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
                } else {
                    0
                },
                "be32({at})"
            );
        }
        assert_eq!((be16(&[], 0), be32(&[], 0), be32(&[1, 2, 3], 0)), (0, 0, 0));
    }
}
