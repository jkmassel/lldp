//! Read and build LLDP frames (IEEE 802.1AB, Link Layer Discovery Protocol). Network devices send
//! them to tell the device at the other end of the cable who they are.
//!
//! `no_std`, no allocation, no dependencies, and no panics on any input: every access into a
//! received frame is bounds-checked. What the crate accepts, refuses and sends follows IEEE Std
//! 802.1AB-2016.
//!
//! An LLDP frame is a list of TLVs. A TLV is one field: its type, its length and its value.
//!
//! # Example
//!
//! ```
//! use lldp_wire::{Builder, Neighbor};
//! let mut buf = [0u8; 128];
//! let mac = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];
//! let mut b = Builder::new(&mut buf, mac);
//! b.chassis_mac(mac).port_mac(mac).ttl(120).system_name(b"unit-1").management_ipv4([192, 0, 2, 53], 1);
//! let len = b.finish().unwrap();
//!
//! let n = Neighbor::parse(&buf[..len]).unwrap();
//! assert_eq!(n.system_name.as_bytes(), b"unit-1");
//! assert_eq!(n.chassis_id.as_bytes(), b"00:00:5e:00:53:01");
//! ```
//!
//! # Reading and writing
//!
//! There are four ways to read a frame:
//! - [`Neighbor`] is a summary of one frame: which device sent it, from which port, in which VLAN.
//!   It is a copy, with a fixed size. Start here.
//! - [`Frame::tlvs`] gives you every TLV in a frame, as bytes.
//! - [`Frame::network_policy`] is the VLAN and priority that a switch gives a phone or a camera
//!   (LLDP-MED).
//! - [`RawTlv::decode`] and [`Org::decode`] turn the TLVs this crate knows into typed fields.
//!
//! To write a frame, use [`Builder`].
//!
//! # The wire format
//!
//! ```text
//! byte 0            6         12       14
//!      +------------+---------+--------+------------+---------+--------------+- - -+-----+
//!      | to         | from    | type   | Chassis ID | Port ID | Time To Live | ... | End |
//!      | 01:80:C2:  | sender's| 0x88CC | TLV        | TLV     | TLV          | TLVs| TLV |
//!      | 00:00:0E   | MAC     |        |            |         |              |     |     |
//!      +------------+---------+--------+------------+---------+--------------+- - -+-----+
//!                                       these three first, in this order      any order
//!
//! a TLV:                       +----------------+------------------+--------------------+
//!                              | type (7 bits)  | length (9 bits)  | value (0-511 bytes)|
//!                              +----------------+------------------+--------------------+
//!
//! the value of one of type 127, "organisationally specific":
//!                              +----------------+------------------+--------------------+
//!                              | OUI (3 bytes)  | subtype (1 byte) | data               |
//!                              +----------------+------------------+--------------------+
//! ```
//!
//! The OUI says which organisation defined the TLV, and the subtype says which of its TLVs it is.
//! IEEE 802.1 has TLVs about VLANs, and IEEE 802.3 has TLVs about the link.
//!
//! Bridges don't forward frames sent to [`NEAREST_BRIDGE`], the usual address, so such a frame
//! describes the device at the other end of the cable. (An unmanaged switch may forward them
//! anyway.)
//!
//! # Where it differs from the standard
//!
//! - **An IEEE 802.1 or 802.3 TLV longer than its fields is read, not discarded.** Read strictly,
//!   802.1AB-2016 9.2.7.7.2 d) says to discard it. But new editions add fields to the end of these
//!   TLVs, and discarding them would lose a neighbour's VLAN or PoE state whenever that happens.
//!   The crate does apply d) to the optional basic TLVs, whose lengths 802.1AB itself fixes.
//! - **Link Aggregation is decoded with the deprecated IEEE 802.3 layout** under either OUI. It is
//!   now defined in IEEE Std 802.1AX, which was not checked.
//! - **[`Neighbor::same_port`] compares a 64-bit hash** of the whole chassis and port IDs, along
//!   with the text kept of each. Two different ports could in principle compare equal.
//!
//! [`spec/README.md`](https://github.com/jkmassel/lldp/blob/main/lldp-wire/spec/README.md) lists
//! every rule, the test for it, and what was not checked.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

// so that `cargo test` runs the README's examples
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

mod build;
mod codes;
mod neighbor;
mod policy;
mod power;
mod tlv;

pub use build::Builder;
pub use codes::{AddressFamily, ChassisIdSubtype, InterfaceNumbering, MauType, PortIdSubtype};
pub use codes::{AutoNeg, Capability, Supported, VlanId};
pub use codes::{autoneg, capability, dot1, dot3, kind, mdi_power, med, oui, pmd, protocol_vlan};
pub use neighbor::{MAX_TEXT_LEN, MsapId, Neighbor, Text, VLAN_NAME_LEN};
pub use policy::{Application, Dscp, MedCapabilities, MedDevice, NetworkPolicy, VlanPriority};
pub use power::{
    DllPower, PdClass, PdPower, PdSource, PowerExt, PowerPriority, PowerSource, PowerType,
    PowerValue,
};
pub use tlv::{ChassisId, ManagementAddress, Org, OrgTlv, PortId, Tlv};

/// The "nearest bridge" group address, where LLDP is normally sent.
pub const NEAREST_BRIDGE: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E];
/// The "nearest non-TPMR bridge" group address, which two-port MAC relays pass on.
pub const NEAREST_NON_TPMR_BRIDGE: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x03];
/// The "nearest customer bridge" group address, which provider bridges pass on too.
pub const NEAREST_CUSTOMER_BRIDGE: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x00];
/// The Ethernet type of an LLDP frame, 0x88CC.
pub const ETHERTYPE: [u8; 2] = [0x88, 0xCC];
/// Seconds between frames, unless configured otherwise (`msgTxInterval`, 9.2.5.7).
pub const DEFAULT_TX_INTERVAL_S: u32 = 30;
/// The time-to-live that goes with [`DEFAULT_TX_INTERVAL_S`]: interval x hold multiplier (4) + 1,
/// as the 2016 edition defines it (9.2.5.22).
pub const DEFAULT_TTL_S: u16 = 121;
/// Frames to send in quick succession after a new neighbour appears (`txFastInit`, 9.2.5.19).
pub const FAST_TX_COUNT: u32 = 4;
/// Seconds between those frames (`msgFastTx`, 9.2.5.5).
pub const FAST_TX_INTERVAL_S: u32 = 1;
/// The most frames to send in a burst (`txCreditMax`, 9.2.5.17). After that, one more may be sent
/// each second.
pub const TX_CREDIT_MAX: u32 = 5;
/// The largest LLDPDU (the TLVs, without the Ethernet header) an IEEE 802.3 frame can carry.
pub const MAX_LLDPDU_LEN: usize = 1500;
/// Ethernet header length; the TLVs start here.
pub const HEADER_LEN: usize = 14;
/// Shortest frame the wire allows (before the checksum); [`Builder::finish`] pads to this.
pub const MIN_FRAME_LEN: usize = 60;

/// What is wrong with a frame, or with one of its TLVs. Those that name a TLV carry its type number.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Error {
    /// Shorter than an Ethernet header, or the type field isn't 0x88CC.
    NotLldp,
    /// A TLV header or value runs past the end of the frame.
    Truncated,
    /// The first three TLVs aren't Chassis ID, Port ID and Time To Live, in that order.
    MissingMandatory,
    /// A second Chassis ID, Port ID or Time To Live TLV (which invalidates a received frame),
    /// or, when building, a TLV the standard allows only once.
    Duplicate(u8),
    /// A TLV is too short to hold the fields its type requires, its own length fields don't fit
    /// inside it, or it holds a chassis ID, port ID or management address of a length the standard
    /// doesn't allow. On receipt this invalidates the whole frame (9.2.7.7.2 b).
    BadTlv(u8),
    /// A TLV contradicts itself, is longer than its format allows, or holds a value the standard
    /// doesn't allow. Examples are an enabled
    /// capability that the system doesn't have, and text over 255 octets. On receipt only this TLV
    /// is discarded (9.2.7.7.2 c, d). [`Builder::finish`] refuses to build one.
    InvalidTlv(u8),
    /// A Management Address TLV with octets left over after its fields. On receipt it is
    /// ignored and nothing after it is processed (8.5.9.9 f).
    BadLength(u8),
    /// Building: a shutdown frame (time-to-live 0) may hold only the three mandatory TLVs.
    ShutdownNotEmpty,
    /// Building: the buffer is too small, a value is over the 511 octets a TLV can hold, a type
    /// number is over 127, or the TLVs come to more than the 1500 octets a frame can carry.
    NoSpace,
}

/// One TLV as found in a frame: its type number and its value bytes.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct RawTlv<'a> {
    /// Its type number: see [`kind`](mod@crate::kind).
    pub kind: u8,
    /// Its value, without the header.
    pub value: &'a [u8],
}

/// A received frame known to carry the LLDP type field. Nothing else is
/// checked until you call [`Frame::validate`] or decode a TLV.
#[derive(Debug, Clone, Copy)]
pub struct Frame<'a> {
    bytes: &'a [u8],
}

impl<'a> Frame<'a> {
    /// `bytes` is the whole Ethernet frame without its checksum. Trailing padding is fine.
    ///
    /// # Errors
    ///
    /// [`Error::NotLldp`], if it is shorter than an Ethernet header or of another type.
    pub fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < HEADER_LEN || bytes.get(12..14) != Some(&ETHERTYPE[..]) {
            return Err(Error::NotLldp);
        }
        Ok(Frame { bytes })
    }
    /// The destination MAC address.
    pub fn destination(&self) -> [u8; 6] {
        self.six(0)
    }
    /// The source MAC address.
    pub fn source(&self) -> [u8; 6] {
        self.six(6)
    }
    /// The six bytes at `at`. [`Frame::new`] has checked that they are there; if they weren't,
    /// this would return zeros.
    fn six(&self, at: usize) -> [u8; 6] {
        self.bytes
            .get(at..)
            .and_then(|rest| rest.first_chunk())
            .copied()
            .unwrap_or_default()
    }
    /// The whole frame, as given to [`Frame::new`].
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The TLVs in order, up to and including the End TLV. Yields `Err(Truncated)` once, and
    /// then stops, if a TLV runs past the end of the frame. A frame that simply ends where a
    /// TLV would start (no End TLV) just ends the iteration.
    pub fn tlvs(&self) -> TlvIter<'a> {
        TlvIter {
            rest: self.bytes.get(HEADER_LEN..).unwrap_or_default(),
            done: false,
        }
    }

    /// Check a received frame against the standard's rules (IEEE 802.1AB-2016, 9.2.7.7), and
    /// return its time-to-live.
    ///
    /// Checking stops early, and the frame is valid, in three cases:
    /// - at a time-to-live of zero: a shutdown is accepted whatever follows it;
    /// - at an optional TLV that runs past the end of the frame ([`Frame::tlvs`] still returns an
    ///   error for it);
    /// - at a Management Address TLV with octets left over ([`Error::BadLength`]). Ignore that TLV
    ///   and everything after it.
    ///
    /// A TLV that gives [`Error::InvalidTlv`] doesn't make the frame invalid. Ignore only that TLV.
    ///
    /// # Errors
    ///
    /// - [`Error::MissingMandatory`]: the first three TLVs aren't Chassis ID (1 to 255 octets of
    ///   ID), Port ID (likewise) and Time To Live (at least 2 octets).
    /// - [`Error::Truncated`]: one of those three runs past the end of the frame.
    /// - [`Error::Duplicate`]: one of those three appears a second time.
    /// - [`Error::BadTlv`]: a TLV this crate knows is too short for its fields, or holds a
    ///   management address of a length the standard doesn't allow.
    pub fn validate(&self) -> Result<u16, Error> {
        self.walk(&mut |_| {})
    }

    /// Apply the validation rules and hand each optional TLV that survives them to `f`:
    /// TLVs in error or over-long are skipped, and a Management Address TLV with a bad length
    /// ends the walk. A frame can be refused after some TLVs have been handed over, so
    /// callers that collect from `f` must throw away what they have on `Err`.
    // (`dyn`, so that there is one copy of this in the program and not one for each `f`)
    pub(crate) fn walk(&self, f: &mut dyn FnMut(Tlv<'a>)) -> Result<u16, Error> {
        let mut ttl = 0;
        let mut seen = 0;
        for (i, t) in self.tlvs().enumerate() {
            let t = match t {
                Ok(t) => t,
                Err(e) => {
                    if i < 3 {
                        return Err(e);
                    } else {
                        break;
                    }
                } // 9.2.7.7.2 e)
            };
            seen = i + 1;
            match i {
                0 => {
                    if t.kind != kind::CHASSIS_ID || !(2..=256).contains(&t.value.len()) {
                        return Err(Error::MissingMandatory);
                    }
                }
                1 => {
                    if t.kind != kind::PORT_ID || !(2..=256).contains(&t.value.len()) {
                        return Err(Error::MissingMandatory);
                    }
                }
                2 => {
                    if t.kind != kind::TTL || t.value.len() < 2 {
                        return Err(Error::MissingMandatory);
                    }
                    ttl = u16::from_be_bytes([t.value[0], t.value[1]]);
                    if ttl == 0 {
                        return Ok(0);
                    } // 9.2.7.7.1 c) 3) i)
                }
                _ => {
                    if matches!(t.kind, kind::CHASSIS_ID | kind::PORT_ID | kind::TTL) {
                        return Err(Error::Duplicate(t.kind));
                    }
                    match t.decode_optional() {
                        Err(Error::BadTlv(k)) => return Err(Error::BadTlv(k)), // 9.2.7.7.2 b)
                        Err(Error::BadLength(_)) => break,                     // 8.5.9.9 f)
                        Err(_) => {}                                           // 9.2.7.7.2 c), d)
                        Ok(Tlv::Org(o)) if o.is_too_short() => {
                            return Err(Error::BadTlv(kind::ORG));
                        }
                        Ok(tlv) => f(tlv),
                    }
                }
            }
        }
        if seen < 3 {
            return Err(Error::MissingMandatory);
        }
        Ok(ttl)
    }
}

/// Iterator over a frame's TLVs; see [`Frame::tlvs`].
#[derive(Debug, Clone)]
pub struct TlvIter<'a> {
    rest: &'a [u8],
    done: bool,
}

impl<'a> Iterator for TlvIter<'a> {
    type Item = Result<RawTlv<'a>, Error>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.rest.is_empty() {
            return None;
        }
        if self.rest.len() < 2 {
            self.done = true;
            return Some(Err(Error::Truncated));
        }
        let head = u16::from_be_bytes([self.rest[0], self.rest[1]]);
        let (kind, len) = ((head >> 9) as u8, (head & 0x1FF) as usize);
        if self.rest.len() < 2 + len {
            self.done = true;
            return Some(Err(Error::Truncated));
        }
        let value = &self.rest[2..2 + len];
        self.rest = &self.rest[2 + len..];
        if kind == kind::END {
            self.done = true;
        }
        Some(Ok(RawTlv { kind, value }))
    }
}
