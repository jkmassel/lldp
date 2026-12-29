//! A fixed-size summary of one received frame.
use crate::{
    AddressFamily, ChassisIdSubtype, Error, Frame, OrgTlv, PortIdSubtype, RawTlv, Tlv, kind,
    mdi_power,
};

/// A short piece of text copied out of a frame; longer input is cut to `N` bytes (at most 255).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Text<const N: usize> {
    len: u8,
    bytes: [u8; N],
}
impl<const N: usize> Default for Text<N> {
    fn default() -> Self {
        Text {
            len: 0,
            bytes: [0; N],
        }
    }
}
impl<const N: usize> Text<N> {
    /// The first `N` bytes of `s`.
    pub fn from(s: &[u8]) -> Self {
        let mut t = Self::default();
        t.push(s);
        t
    }
    /// For text TLVs: some senders, such as Extreme, include the terminating NUL in the value.
    fn from_text(mut s: &[u8]) -> Self {
        while let [rest @ .., 0] = s {
            s = rest;
        }
        Self::from(s)
    }
    /// The text, cut to `N` bytes. Names and descriptions also lose any NULs at the end. It is
    /// usually UTF-8, but may not be: the sender may use something else, or the cut may fall
    /// inside a character.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len as usize).unwrap_or_default()
    }
    /// Whether there is no text.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    fn push(&mut self, s: &[u8]) {
        for &c in s {
            if (self.len as usize) < N && self.len < 255 {
                self.bytes[self.len as usize] = c;
                self.len += 1;
            }
        }
    }
}

/// Bytes kept of a chassis or port ID's text.
pub const ID_LEN: usize = 40;
/// Bytes kept of a system name or port description.
pub const NAME_LEN: usize = 48;
/// Bytes kept of a system description.
pub const DESCRIPTION_LEN: usize = 96;
/// Bytes kept of a VLAN's name: all the standard allows.
pub const VLAN_NAME_LEN: usize = 32;

/// What the device at the other end of the cable says about itself and about our port.
/// Everything is copied out of the frame, so this can be kept after the frame is gone.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Neighbor {
    /// Which device this is. A MAC address is written `aa:bb:cc:dd:ee:ff`, and an IPv4 address
    /// `192.0.2.1`. Anything else is the bytes sent, which may not be text.
    pub chassis_id: Text<ID_LEN>,
    /// Which of its ports this is, in the same form. On a switch, this is its name for the port
    /// we are plugged into.
    pub port_id: Text<ID_LEN>,
    /// Seconds this stays valid from when it was received; 0 = the sender is stopping.
    pub ttl: u16,
    /// The sender's description of the port; empty if it sent nothing.
    pub port_description: Text<NAME_LEN>,
    /// The device's name; empty if it sent none.
    pub system_name: Text<NAME_LEN>,
    /// What the device is, often its model and software version; empty if it sent nothing.
    pub system_description: Text<DESCRIPTION_LEN>,
    /// The first IPv4 management address; 0.0.0.0 = none. Other kinds, such as IPv6, are not kept
    /// here: find them with [`Frame::tlvs`].
    pub management_ip: [u8; 4],
    /// The VLAN of frames without a VLAN tag on this port (IEEE 802.1 Port VLAN ID); 0 = the port
    /// has none, or the sender didn't say.
    pub port_vlan: u16,
    /// That VLAN's name, if the sender lists it.
    pub port_vlan_name: Text<VLAN_NAME_LEN>,
    /// The sender's maximum frame size (IEEE 802.3), as sent; 0 if it sent none, or sent 0, as
    /// some AV-over-IP encoders do.
    pub max_frame_size: u16,
    /// The sender says its port is the kind that supplies power (a PSE, IEEE 802.3 Power Via MDI).
    /// For whether PoE is supported and enabled on it, see [`OrgTlv::PowerViaMdi`](crate::OrgTlv).
    pub power_sourcing: bool,
    /// A hash of the complete chassis ID and port ID (subtypes included). The text above is cut to
    /// `ID_LEN`, but the standard identifies a neighbour by its whole chassis ID and port ID (the
    /// "MSAP identifier", 9.2.7.7.1).
    msap: u64,
}

impl Neighbor {
    /// Summarise a frame. Optional TLVs that the standard says to discard are left out: those in
    /// error, too long, or cut off by the end of the frame. So is everything after a time-to-live
    /// of zero, or after a Management Address TLV of the wrong length.
    ///
    /// # Errors
    ///
    /// Those of [`Frame::validate`].
    pub fn from_frame(frame: &Frame) -> Result<Neighbor, Error> {
        let mut n = Neighbor::default();
        // The identity comes from the first two TLVs, which validation has checked.
        let mut ids = frame.tlvs();
        let (chassis, port) = (ids.next(), ids.next());
        n.ttl = frame.walk(|tlv| match tlv {
            Tlv::PortDescription(s) => n.port_description = Text::from_text(s),
            Tlv::SystemName(s) => n.system_name = Text::from_text(s),
            Tlv::SystemDescription(s) => n.system_description = Text::from_text(s),
            Tlv::ManagementAddress(m) => {
                if n.management_ip == [0; 4]
                    && let Some(ip) = m.ipv4()
                {
                    n.management_ip = ip;
                }
            }
            Tlv::Org(org) => match org.decode() {
                OrgTlv::PortVlanId(v) => n.port_vlan = v,
                OrgTlv::MaxFrameSize(s) => n.max_frame_size = s,
                OrgTlv::PowerViaMdi { support, .. } => {
                    n.power_sourcing = support & mdi_power::PSE != 0
                }
                _ => {}
            },
            _ => {}
        })?;
        if let (Some(Ok(c)), Some(Ok(p))) = (chassis, port) {
            if let (Ok(Tlv::ChassisId(c_id)), Ok(Tlv::PortId(p_id))) = (c.decode(), p.decode()) {
                n.chassis_id = id_text(
                    c_id.value,
                    c_id.subtype == ChassisIdSubtype::MacAddress,
                    c_id.subtype == ChassisIdSubtype::NetworkAddress,
                );
                n.port_id = id_text(
                    p_id.value,
                    p_id.subtype == PortIdSubtype::MacAddress,
                    p_id.subtype == PortIdSubtype::NetworkAddress,
                );
            }
            n.msap = msap_hash(&c, &p);
        }
        // The name of the port's own VLAN, wherever in the frame the name and the ID come
        // (optional TLVs may be in any order).
        if n.port_vlan != 0 {
            let (vid, mut name) = (n.port_vlan, Text::default());
            let _ = frame.walk(|tlv| {
                if let Tlv::Org(org) = tlv
                    && let OrgTlv::VlanName { vlan, name: text } = org.decode()
                    && vlan == vid
                    && name.is_empty()
                {
                    name = Text::from_text(text);
                }
            });
            n.port_vlan_name = name;
        }
        Ok(n)
    }
    /// Summarise a raw Ethernet frame.
    ///
    /// # Errors
    ///
    /// Those of [`Frame::new`] and [`Frame::validate`].
    pub fn parse(bytes: &[u8]) -> Result<Neighbor, Error> {
        Self::from_frame(&Frame::new(bytes)?)
    }

    /// Whether both are the same device and port. Use this to follow one neighbour when several
    /// are heard. It compares a 64-bit hash of the whole chassis and port IDs, and the text kept
    /// of each.
    pub fn same_port(&self, other: &Neighbor) -> bool {
        self.msap == other.msap
            && self.chassis_id == other.chassis_id
            && self.port_id == other.port_id
    }
    /// Whether both are the same device and port, with no sign that the port's VLAN changed: they
    /// give the same port VLAN, or at least one of them gives none. (A missing VLAN TLV doesn't
    /// mean a move: the sender may not send one, or the frame may have been cut short, which the
    /// standard still accepts.)
    pub fn same_attachment(&self, other: &Neighbor) -> bool {
        self.same_port(other)
            && (self.port_vlan == other.port_vlan || self.port_vlan == 0 || other.port_vlan == 0)
    }
}

/// FNV-1a over both identifier TLVs' values (subtype octet first), with the chassis ID's length
/// mixed in so the boundary between the two can't shift unnoticed.
fn msap_hash(chassis: &RawTlv, port: &RawTlv) -> u64 {
    debug_assert!(chassis.kind == kind::CHASSIS_ID && port.kind == kind::PORT_ID);
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    let mut eat = |b: u8| {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    };
    eat(chassis.value.len() as u8);
    eat((chassis.value.len() >> 8) as u8);
    for &b in chassis.value {
        eat(b);
    }
    for &b in port.value {
        eat(b);
    }
    h
}

/// A chassis or port ID as text: a MAC address in hex, an IPv4 network address dotted (the
/// family number leads a network address), anything else as it was sent.
fn id_text(value: &[u8], mac: bool, network: bool) -> Text<ID_LEN> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut t = Text::default();
    if mac && value.len() == 6 {
        for (i, &b) in value.iter().enumerate() {
            if i > 0 {
                t.push(b":");
            }
            t.push(&[HEX[(b >> 4) as usize], HEX[(b & 15) as usize]]);
        }
    } else if network
        && value.len() == 5
        && AddressFamily::from_number(value[0]) == AddressFamily::Ipv4
    {
        for (i, &b) in value[1..].iter().enumerate() {
            if i > 0 {
                t.push(b".");
            }
            if b >= 100 {
                t.push(&[b'0' + b / 100]);
            }
            if b >= 10 {
                t.push(&[b'0' + b / 10 % 10]);
            }
            t.push(&[b'0' + b % 10]);
        }
    } else {
        t.push(value);
    }
    t
}
