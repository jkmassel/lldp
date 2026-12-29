//! The numbers LLDP's fields are coded in, by name.
//!
//! Where a field picks one of a set, it is an enum here, with `Other(n)` for a number this
//! crate has no name for, so that a received frame is always read without loss. `number` and
//! `from_number` go to and from the wire's value; `from_number` never gives `Other` for a number
//! that has a name. Where a field is a set of bits, the bits are constants.

/// What kind of identifier a Chassis ID is (Table 8-2).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ChassisIdSubtype {
    ChassisComponent,
    InterfaceAlias,
    PortComponent,
    MacAddress,
    NetworkAddress,
    InterfaceName,
    LocallyAssigned,
    Other(u8),
}
impl ChassisIdSubtype {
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
    pub fn number(self) -> u8 {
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

/// What kind of identifier a Port ID is (Table 8-3). The numbers are not the Chassis ID's.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PortIdSubtype {
    InterfaceAlias,
    PortComponent,
    MacAddress,
    NetworkAddress,
    InterfaceName,
    AgentCircuitId,
    LocallyAssigned,
    Other(u8),
}
impl PortIdSubtype {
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
    pub fn number(self) -> u8 {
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
    Ipv4,
    Ipv6,
    All802,
    Other(u8),
}
impl AddressFamily {
    pub fn from_number(n: u8) -> Self {
        match n {
            1 => Self::Ipv4,
            2 => Self::Ipv6,
            6 => Self::All802,
            n => Self::Other(n),
        }
    }
    pub fn number(self) -> u8 {
        match self {
            Self::Ipv4 => 1,
            Self::Ipv6 => 2,
            Self::All802 => 6,
            Self::Other(n) => n,
        }
    }
}

/// How a Management Address TLV's interface number is to be read (8.5.9.5).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum InterfaceNumbering {
    Unknown,
    IfIndex,
    SystemPortNumber,
    Other(u8),
}
impl InterfaceNumbering {
    pub fn from_number(n: u8) -> Self {
        match n {
            1 => Self::Unknown,
            2 => Self::IfIndex,
            3 => Self::SystemPortNumber,
            n => Self::Other(n),
        }
    }
    pub fn number(self) -> u8 {
        match self {
            Self::Unknown => 1,
            Self::IfIndex => 2,
            Self::SystemPortNumber => 3,
            Self::Other(n) => n,
        }
    }
}

/// The mode a link is running in: an IANA MAU type (`dot3MauType`), as the IEEE 802.3 MAC/PHY
/// TLV carries it. Only the twisted-pair modes have names here; `Unknown` (0) is what is sent
/// with the link down.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum MauType {
    Unknown,
    Base10THalf,
    Base10TFull,
    Base100TxHalf,
    Base100TxFull,
    Base1000THalf,
    Base1000TFull,
    Other(u16),
}
impl MauType {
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
    pub fn number(self) -> u16 {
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
    pub const END: u8 = 0;
    pub const CHASSIS_ID: u8 = 1;
    pub const PORT_ID: u8 = 2;
    pub const TTL: u8 = 3;
    pub const PORT_DESCRIPTION: u8 = 4;
    pub const SYSTEM_NAME: u8 = 5;
    pub const SYSTEM_DESCRIPTION: u8 = 6;
    pub const CAPABILITIES: u8 = 7;
    pub const MANAGEMENT_ADDRESS: u8 = 8;
    pub const ORG: u8 = 127;
}

/// Organisationally unique identifiers of the standard TLV sets.
pub mod oui {
    pub const IEEE_8021: [u8; 3] = [0x00, 0x80, 0xC2];
    pub const IEEE_8023: [u8; 3] = [0x00, 0x12, 0x0F];
    pub const TIA_MED: [u8; 3] = [0x00, 0x12, 0xBB];
}

/// Subtypes of the IEEE 802.1 organisationally specific TLVs (802.1Q Annex D).
pub mod dot1 {
    pub const PORT_VLAN_ID: u8 = 1;
    pub const PORT_AND_PROTOCOL_VLAN_ID: u8 = 2;
    pub const VLAN_NAME: u8 = 3;
    pub const PROTOCOL_IDENTITY: u8 = 4;
    pub const VID_USAGE_DIGEST: u8 = 5;
    pub const MANAGEMENT_VID: u8 = 6;
    pub const LINK_AGGREGATION: u8 = 7;
}

/// Subtypes of the IEEE 802.3 organisationally specific TLVs (802.3 clause 79).
pub mod dot3 {
    pub const MAC_PHY: u8 = 1;
    pub const POWER_VIA_MDI: u8 = 2;
    pub const LINK_AGGREGATION: u8 = 3;
    pub const MAX_FRAME_SIZE: u8 = 4;
}

/// System capability bits (Capabilities TLV).
pub mod capability {
    pub const OTHER: u16 = 0x0001;
    pub const REPEATER: u16 = 0x0002;
    pub const BRIDGE: u16 = 0x0004;
    pub const WLAN_AP: u16 = 0x0008;
    pub const ROUTER: u16 = 0x0010;
    pub const TELEPHONE: u16 = 0x0020;
    pub const DOCSIS: u16 = 0x0040;
    pub const STATION_ONLY: u16 = 0x0080;
    pub const C_VLAN: u16 = 0x0100;
    pub const S_VLAN: u16 = 0x0200;
    pub const TPMR: u16 = 0x0400;
}

/// Bits of the MAC/PHY TLV's auto-negotiation octet.
pub mod autoneg {
    pub const SUPPORTED: u8 = 0x01;
    pub const ENABLED: u8 = 0x02;
}

/// What a PHY advertises, in the MAC/PHY TLV: the IANA MAU MIB's capability bits
/// (`IANAifMauAutoNegCapBits`), which number from the top bit.
pub mod pmd {
    pub const BASE_10T: u16 = 0x4000;
    pub const BASE_10T_FULL: u16 = 0x2000;
    pub const BASE_100TX: u16 = 0x0800;
    pub const BASE_100TX_FULL: u16 = 0x0400;
    pub const PAUSE: u16 = 0x0080;
    pub const ASYMMETRIC_PAUSE: u16 = 0x0040;
    pub const BASE_1000T: u16 = 0x0002;
    pub const BASE_1000T_FULL: u16 = 0x0001;
}

/// Bits of the Port And Protocol VLAN ID TLV's flags octet.
pub mod protocol_vlan {
    pub const SUPPORTED: u8 = 0x02;
    pub const ENABLED: u8 = 0x04;
}

/// Bits of the Power Via MDI TLV's support octet.
pub mod mdi_power {
    /// This end sources power (it is the PSE, not the powered device).
    pub const PSE: u8 = 0x01;
    pub const SUPPORTED: u8 = 0x02;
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
