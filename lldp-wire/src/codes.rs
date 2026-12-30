//! Names for the numbers in LLDP's fields.
//!
//! A field that holds one value from a list is an enum. A number that has no name in this crate
//! becomes `Other(n)`, so nothing in a received frame is lost. `from_number` and `number` convert
//! from and to the number in the frame. `from_number` never returns `Other` for a number that has
//! a name. A field that holds a set of bits has a constant for each bit.

/// What kind of identifier a Chassis ID is (Table 8-2).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ChassisIdSubtype {
    /// `entPhysicalAlias` of a chassis (1).
    ChassisComponent,
    /// `ifAlias` (2).
    InterfaceAlias,
    /// `entPhysicalAlias` of a port or backplane (3).
    PortComponent,
    /// A MAC address (4).
    MacAddress,
    /// A network address, its [`AddressFamily`] number first (5).
    NetworkAddress,
    /// `ifName` (6).
    InterfaceName,
    /// Whatever the sender chose (7).
    LocallyAssigned,
    /// A number that has no name in this crate.
    Other(u8),
}
impl ChassisIdSubtype {
    /// The name for a number in a frame.
    pub fn from_number(n: u8) -> Self {
        match n {
            1 => Self::ChassisComponent,
            2 => Self::InterfaceAlias,
            3 => Self::PortComponent,
            4 => Self::MacAddress,
            5 => Self::NetworkAddress,
            6 => Self::InterfaceName,
            7 => Self::LocallyAssigned,
            n => Self::Other(n),
        }
    }
    /// The number to put in a frame.
    pub const fn number(self) -> u8 {
        match self {
            Self::ChassisComponent => 1,
            Self::InterfaceAlias => 2,
            Self::PortComponent => 3,
            Self::MacAddress => 4,
            Self::NetworkAddress => 5,
            Self::InterfaceName => 6,
            Self::LocallyAssigned => 7,
            Self::Other(n) => n,
        }
    }
}

/// What kind of identifier a Port ID is (Table 8-3). The numbers differ from the
/// Chassis ID's.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PortIdSubtype {
    /// `ifAlias` (1).
    InterfaceAlias,
    /// `entPhysicalAlias` of a port or backplane (2).
    PortComponent,
    /// A MAC address (3).
    MacAddress,
    /// A network address, its [`AddressFamily`] number first (4).
    NetworkAddress,
    /// `ifName` (5).
    InterfaceName,
    /// A DHCP relay agent's circuit ID, as in RFC 3046 (6).
    AgentCircuitId,
    /// Whatever the sender chose (7).
    LocallyAssigned,
    /// A number that has no name in this crate.
    Other(u8),
}
impl PortIdSubtype {
    /// The name for a number in a frame.
    pub fn from_number(n: u8) -> Self {
        match n {
            1 => Self::InterfaceAlias,
            2 => Self::PortComponent,
            3 => Self::MacAddress,
            4 => Self::NetworkAddress,
            5 => Self::InterfaceName,
            6 => Self::AgentCircuitId,
            7 => Self::LocallyAssigned,
            n => Self::Other(n),
        }
    }
    /// The number to put in a frame.
    pub const fn number(self) -> u8 {
        match self {
            Self::InterfaceAlias => 1,
            Self::PortComponent => 2,
            Self::MacAddress => 3,
            Self::NetworkAddress => 4,
            Self::InterfaceName => 5,
            Self::AgentCircuitId => 6,
            Self::LocallyAssigned => 7,
            Self::Other(n) => n,
        }
    }
}

/// An IANA address family number, as a Management Address (and a network-address ID) carries it.
/// `All802` is a MAC address.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum AddressFamily {
    /// IPv4 (1).
    Ipv4,
    /// IPv6 (2).
    Ipv6,
    /// A MAC address (6).
    All802,
    /// A number that has no name in this crate.
    Other(u8),
}
impl AddressFamily {
    /// The name for a number in a frame.
    pub fn from_number(n: u8) -> Self {
        match n {
            1 => Self::Ipv4,
            2 => Self::Ipv6,
            6 => Self::All802,
            n => Self::Other(n),
        }
    }
    /// The number to put in a frame.
    pub const fn number(self) -> u8 {
        match self {
            Self::Ipv4 => 1,
            Self::Ipv6 => 2,
            Self::All802 => 6,
            Self::Other(n) => n,
        }
    }
}

/// What kind of number a Management Address TLV's interface number is (8.5.9.5).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum InterfaceNumbering {
    /// The sender doesn't say (1).
    Unknown,
    /// An `ifIndex` (2).
    IfIndex,
    /// A system port number (3).
    SystemPortNumber,
    /// A number that has no name in this crate.
    Other(u8),
}
impl InterfaceNumbering {
    /// The name for a number in a frame.
    pub fn from_number(n: u8) -> Self {
        match n {
            1 => Self::Unknown,
            2 => Self::IfIndex,
            3 => Self::SystemPortNumber,
            n => Self::Other(n),
        }
    }
    /// The number to put in a frame.
    pub const fn number(self) -> u8 {
        match self {
            Self::Unknown => 1,
            Self::IfIndex => 2,
            Self::SystemPortNumber => 3,
            Self::Other(n) => n,
        }
    }
}

/// The mode a link is running in: an IANA MAU type (`dot3MauType`), as the IEEE 802.3 MAC/PHY
/// TLV carries it. Only the 10BASE-T, 100BASE-TX and 1000BASE-T modes have names here.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum MauType {
    /// No mode, or none known (0).
    Unknown,
    /// 10BASE-T, half duplex (10).
    Base10THalf,
    /// 10BASE-T, full duplex (11).
    Base10TFull,
    /// 100BASE-TX, half duplex (15).
    Base100TxHalf,
    /// 100BASE-TX, full duplex (16).
    Base100TxFull,
    /// 1000BASE-T, half duplex (29).
    Base1000THalf,
    /// 1000BASE-T, full duplex (30).
    Base1000TFull,
    /// A number that has no name in this crate.
    Other(u16),
}
impl MauType {
    /// The name for a number in a frame.
    pub fn from_number(n: u16) -> Self {
        match n {
            0 => Self::Unknown,
            10 => Self::Base10THalf,
            11 => Self::Base10TFull,
            15 => Self::Base100TxHalf,
            16 => Self::Base100TxFull,
            29 => Self::Base1000THalf,
            30 => Self::Base1000TFull,
            n => Self::Other(n),
        }
    }
    /// The number to put in a frame.
    pub const fn number(self) -> u16 {
        match self {
            Self::Unknown => 0,
            Self::Base10THalf => 10,
            Self::Base10TFull => 11,
            Self::Base100TxHalf => 15,
            Self::Base100TxFull => 16,
            Self::Base1000THalf => 29,
            Self::Base1000TFull => 30,
            Self::Other(n) => n,
        }
    }
}

/// TLV type numbers.
pub mod kind {
    /// End Of LLDPDU.
    pub const END: u8 = 0;
    /// Chassis ID.
    pub const CHASSIS_ID: u8 = 1;
    /// Port ID.
    pub const PORT_ID: u8 = 2;
    /// Time To Live.
    pub const TTL: u8 = 3;
    /// Port Description.
    pub const PORT_DESCRIPTION: u8 = 4;
    /// System Name.
    pub const SYSTEM_NAME: u8 = 5;
    /// System Description.
    pub const SYSTEM_DESCRIPTION: u8 = 6;
    /// System Capabilities.
    pub const CAPABILITIES: u8 = 7;
    /// Management Address.
    pub const MANAGEMENT_ADDRESS: u8 = 8;
    /// Organisationally specific.
    pub const ORG: u8 = 127;
}

/// Organisationally unique identifiers of the standard TLV sets.
pub mod oui {
    /// IEEE 802.1: subtypes in [`dot1`](crate::dot1).
    pub const IEEE_8021: [u8; 3] = [0x00, 0x80, 0xC2];
    /// IEEE 802.3: subtypes in [`dot3`](crate::dot3).
    pub const IEEE_8023: [u8; 3] = [0x00, 0x12, 0x0F];
    /// TIA's LLDP-MED: subtypes in [`med`](mod@crate::med).
    pub const TIA_MED: [u8; 3] = [0x00, 0x12, 0xBB];
}

/// LLDP-MED (ANSI/TIA-1057): the subtypes of its TLVs, and the bits of its Capabilities TLV.
///
/// This crate reads and writes the first two: see [`Frame::network_policy`](crate::Frame) and
/// [`Builder::med`](crate::Builder::med). For the others, use [`Org`](crate::Org).
pub mod med {
    /// LLDP-MED Capabilities.
    pub const CAPABILITIES: u8 = 1;
    /// Network Policy.
    pub const NETWORK_POLICY: u8 = 2;
    /// Location Identification.
    pub const LOCATION: u8 = 3;
    /// Extended Power-via-MDI.
    pub const EXTENDED_POWER: u8 = 4;
    /// Inventory: hardware revision.
    pub const HARDWARE_REVISION: u8 = 5;
    /// Inventory: firmware revision.
    pub const FIRMWARE_REVISION: u8 = 6;
    /// Inventory: software revision.
    pub const SOFTWARE_REVISION: u8 = 7;
    /// Inventory: serial number.
    pub const SERIAL_NUMBER: u8 = 8;
    /// Inventory: manufacturer.
    pub const MANUFACTURER: u8 = 9;
    /// Inventory: model.
    pub const MODEL: u8 = 10;
    /// Inventory: asset ID.
    pub const ASSET_ID: u8 = 11;

    /// Supports the Capabilities TLV.
    pub const SUPPORTS_CAPABILITIES: u16 = 1 << 0;
    /// Supports network policies.
    pub const SUPPORTS_NETWORK_POLICY: u16 = 1 << 1;
    /// Supports location identification.
    pub const SUPPORTS_LOCATION: u16 = 1 << 2;
    /// Supports extended power, as the supplying device.
    pub const SUPPORTS_POWER_PSE: u16 = 1 << 3;
    /// Supports extended power, as the powered device.
    pub const SUPPORTS_POWER_PD: u16 = 1 << 4;
    /// Supports the inventory TLVs.
    pub const SUPPORTS_INVENTORY: u16 = 1 << 5;
}

/// Subtypes of the IEEE 802.1 organisationally specific TLVs (802.1Q Annex D).
pub mod dot1 {
    /// Port VLAN ID.
    pub const PORT_VLAN_ID: u8 = 1;
    /// Port And Protocol VLAN ID.
    pub const PORT_AND_PROTOCOL_VLAN_ID: u8 = 2;
    /// VLAN Name.
    pub const VLAN_NAME: u8 = 3;
    /// Protocol Identity.
    pub const PROTOCOL_IDENTITY: u8 = 4;
    /// VID Usage Digest.
    pub const VID_USAGE_DIGEST: u8 = 5;
    /// Management VID.
    pub const MANAGEMENT_VID: u8 = 6;
    /// Link Aggregation. Replaces the deprecated IEEE 802.3 one.
    pub const LINK_AGGREGATION: u8 = 7;
}

/// Subtypes of the IEEE 802.3 organisationally specific TLVs (802.3 clause 79).
pub mod dot3 {
    /// MAC/PHY Configuration/Status.
    pub const MAC_PHY: u8 = 1;
    /// Power Via MDI (PoE).
    pub const POWER_VIA_MDI: u8 = 2;
    /// Link Aggregation. Deprecated: use the IEEE 802.1 one.
    pub const LINK_AGGREGATION: u8 = 3;
    /// Maximum Frame Size.
    pub const MAX_FRAME_SIZE: u8 = 4;
}

/// A VLAN number that a port can be in: 1 to 4094.
#[derive(Debug, PartialEq, Eq, Clone, Copy, PartialOrd, Ord, Hash)]
pub struct VlanId(u16);
impl VlanId {
    /// `None` if `vlan` is 0 or over 4094.
    pub const fn new(vlan: u16) -> Option<Self> {
        if vlan >= 1 && vlan <= 4094 {
            Some(VlanId(vlan))
        } else {
            None
        }
    }
    /// The number.
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Whether a port negotiates its speed and duplex with the other end.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum AutoNeg {
    /// The port can't.
    Unsupported,
    /// It can, but this is turned off.
    Disabled,
    /// It can, and does.
    Enabled,
}
impl AutoNeg {
    /// Its bits in a frame, from [`autoneg`].
    pub const fn bits(self) -> u8 {
        match self {
            Self::Unsupported => 0,
            Self::Disabled => autoneg::SUPPORTED,
            Self::Enabled => autoneg::SUPPORTED | autoneg::ENABLED,
        }
    }
}

/// Something a device can do (Table 8-4), for [`Builder::capabilities`](crate::Builder::capabilities).
///
/// "Station only" is not here, because it can't be combined with the others: use
/// [`Builder::station_only`](crate::Builder::station_only).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Capability {
    /// Something not listed here.
    Other,
    /// Repeater.
    Repeater,
    /// Bridge (a switch).
    Bridge,
    /// Wireless access point.
    WlanAp,
    /// Router.
    Router,
    /// Telephone.
    Telephone,
    /// DOCSIS cable device.
    Docsis,
    /// C-VLAN component of a bridge.
    CVlan,
    /// S-VLAN component of a bridge.
    SVlan,
    /// Two-port MAC relay.
    Tpmr,
}
impl Capability {
    /// Its bit in a received frame, from [`capability`].
    pub const fn bit(self) -> u16 {
        match self {
            Self::Other => capability::OTHER,
            Self::Repeater => capability::REPEATER,
            Self::Bridge => capability::BRIDGE,
            Self::WlanAp => capability::WLAN_AP,
            Self::Router => capability::ROUTER,
            Self::Telephone => capability::TELEPHONE,
            Self::Docsis => capability::DOCSIS,
            Self::CVlan => capability::C_VLAN,
            Self::SVlan => capability::S_VLAN,
            Self::Tpmr => capability::TPMR,
        }
    }
}

/// A capability the device has, and whether it is turned on.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Supported {
    /// The device can do this, and it is on.
    Enabled(Capability),
    /// The device can do this, but it is off.
    Disabled(Capability),
}

/// System capability bits in a received Capabilities TLV.
pub mod capability {
    /// Something not listed here.
    pub const OTHER: u16 = 0x0001;
    /// Repeater.
    pub const REPEATER: u16 = 0x0002;
    /// Bridge (a switch).
    pub const BRIDGE: u16 = 0x0004;
    /// Wireless access point.
    pub const WLAN_AP: u16 = 0x0008;
    /// Router.
    pub const ROUTER: u16 = 0x0010;
    /// Telephone.
    pub const TELEPHONE: u16 = 0x0020;
    /// DOCSIS cable device.
    pub const DOCSIS: u16 = 0x0040;
    /// An end station and nothing else. Don't combine it with another bit.
    pub const STATION_ONLY: u16 = 0x0080;
    /// C-VLAN component of a bridge.
    pub const C_VLAN: u16 = 0x0100;
    /// S-VLAN component of a bridge.
    pub const S_VLAN: u16 = 0x0200;
    /// Two-port MAC relay.
    pub const TPMR: u16 = 0x0400;
}

/// Bits of the MAC/PHY TLV's auto-negotiation octet.
pub mod autoneg {
    /// The port can auto-negotiate.
    pub const SUPPORTED: u8 = 0x01;
    /// Auto-negotiation is on.
    pub const ENABLED: u8 = 0x02;
}

/// What a PHY advertises, in the MAC/PHY TLV: the IANA MAU MIB's capability bits
/// (`IANAifMauAutoNegCapBits`), which number from the top bit.
pub mod pmd {
    /// 10BASE-T, half duplex.
    pub const BASE_10T: u16 = 0x4000;
    /// 10BASE-T, full duplex.
    pub const BASE_10T_FULL: u16 = 0x2000;
    /// 100BASE-TX, half duplex.
    pub const BASE_100TX: u16 = 0x0800;
    /// 100BASE-TX, full duplex.
    pub const BASE_100TX_FULL: u16 = 0x0400;
    /// Pause, on a full-duplex link.
    pub const PAUSE: u16 = 0x0080;
    /// Asymmetric pause, on a full-duplex link.
    pub const ASYMMETRIC_PAUSE: u16 = 0x0040;
    /// 1000BASE-T, half duplex.
    pub const BASE_1000T: u16 = 0x0002;
    /// 1000BASE-T, full duplex.
    pub const BASE_1000T_FULL: u16 = 0x0001;
}

/// Bits of the Port And Protocol VLAN ID TLV's flags octet.
pub mod protocol_vlan {
    /// The port supports port and protocol VLANs.
    pub const SUPPORTED: u8 = 0x02;
    /// They are enabled on it.
    pub const ENABLED: u8 = 0x04;
}

/// Bits of the Power Via MDI TLV's support octet.
pub mod mdi_power {
    /// This end sources power (it is the PSE, not the powered device).
    pub const PSE: u8 = 0x01;
    /// The port supports power over the cable.
    pub const SUPPORTED: u8 = 0x02;
    /// It is enabled.
    pub const ENABLED: u8 = 0x04;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_number_goes_there_and_back() {
        for n in 0..=255u8 {
            assert_eq!(ChassisIdSubtype::from_number(n).number(), n);
            assert_eq!(PortIdSubtype::from_number(n).number(), n);
            assert_eq!(AddressFamily::from_number(n).number(), n);
            assert_eq!(InterfaceNumbering::from_number(n).number(), n);
        }
        for n in 0..=u16::MAX {
            assert_eq!(MauType::from_number(n).number(), n);
        }
    }

    #[test]
    fn the_names_are_the_standards_numbers() {
        // Tables 8-2 and 8-3: a MAC address is subtype 4 of a chassis ID and 3 of a port ID
        assert_eq!(
            (
                ChassisIdSubtype::MacAddress.number(),
                PortIdSubtype::MacAddress.number()
            ),
            (4, 3)
        );
        assert_eq!(
            (
                ChassisIdSubtype::NetworkAddress.number(),
                PortIdSubtype::NetworkAddress.number()
            ),
            (5, 4)
        );
        assert_eq!(
            (
                ChassisIdSubtype::LocallyAssigned.number(),
                PortIdSubtype::LocallyAssigned.number()
            ),
            (7, 7)
        );
        assert_eq!(ChassisIdSubtype::from_number(0), ChassisIdSubtype::Other(0)); // reserved
        assert_eq!(PortIdSubtype::from_number(8), PortIdSubtype::Other(8));
        // IANA address families, and the interface numbering subtypes of 8.5.9.5
        assert_eq!(
            (
                AddressFamily::Ipv4.number(),
                AddressFamily::Ipv6.number(),
                AddressFamily::All802.number()
            ),
            (1, 2, 6)
        );
        assert_eq!(
            (
                InterfaceNumbering::Unknown.number(),
                InterfaceNumbering::IfIndex.number(),
                InterfaceNumbering::SystemPortNumber.number()
            ),
            (1, 2, 3)
        );
        // IANA dot3MauType
        assert_eq!(
            [
                MauType::Base10THalf,
                MauType::Base10TFull,
                MauType::Base100TxHalf,
                MauType::Base100TxFull,
                MauType::Base1000THalf,
                MauType::Base1000TFull
            ]
            .map(MauType::number),
            [10, 11, 15, 16, 29, 30]
        );
        assert_eq!(MauType::from_number(54), MauType::Other(54));
        // what tcpdump decodes as 10/100 half and full
        assert_eq!(
            pmd::BASE_10T | pmd::BASE_10T_FULL | pmd::BASE_100TX | pmd::BASE_100TX_FULL,
            0x6C00
        );
    }
}
