//! A fixed-size summary of one received frame.
use crate::{ChassisId, Error, Frame, OrgTlv, PortId, Tlv, mdi_power};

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
    /// The first IPv4 management address that isn't 0.0.0.0. Other kinds, such as IPv6, are not kept
    /// here: find them with [`Frame::tlvs`].
    pub management_ip: Option<[u8; 4]>,
    /// The VLAN of frames without a VLAN tag on this port (IEEE 802.1 Port VLAN ID).
    /// `None` if the port has none, or the sender didn't say. The number is as sent, and may be over
    /// 4094.
    pub port_vlan: Option<u16>,
    /// That VLAN's name, if the sender lists it.
    pub port_vlan_name: Text<VLAN_NAME_LEN>,
    /// The sender's maximum frame size (IEEE 802.3), as sent. `None` if it sent none, or sent
    /// 0, as some AV-over-IP encoders do.
    pub max_frame_size: Option<u16>,
    /// The sender says its port is the kind that supplies power (a PSE, IEEE 802.3 Power Via MDI).
    /// For whether PoE is supported and enabled on it, see [`OrgTlv::PowerViaMdi`](crate::OrgTlv).
    pub power_sourcing: bool,
    /// The text above is cut to `ID_LEN`, but the standard identifies a neighbour by its whole
    /// chassis ID and port ID.
    msap: MsapId,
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
                if n.management_ip.is_none() {
                    n.management_ip = m.ipv4().filter(|ip| *ip != [0; 4]);
                }
            }
            Tlv::Org(org) => match org.decode() {
                OrgTlv::PortVlanId(v) => n.port_vlan = (v != 0).then_some(v),
                OrgTlv::MaxFrameSize(s) => n.max_frame_size = (s != 0).then_some(s),
                OrgTlv::PowerViaMdi { support, .. } => {
                    n.power_sourcing = support & mdi_power::PSE != 0
                }
                _ => {}
            },
            _ => {}
        })?;
        if let (Some(Ok(c)), Some(Ok(p))) = (chassis, port) {
            if let (Ok(Tlv::ChassisId(c_id)), Ok(Tlv::PortId(p_id))) = (c.decode(), p.decode()) {
                n.chassis_id = match c_id {
                    ChassisId::Mac(mac) => mac_text(mac),
                    ChassisId::Ipv4(ip) => ipv4_text(ip),
                    _ => Text::from(c.value.get(1..).unwrap_or_default()),
                };
                n.port_id = match p_id {
                    PortId::Mac(mac) => mac_text(mac),
                    PortId::Ipv4(ip) => ipv4_text(ip),
                    _ => Text::from(p.value.get(1..).unwrap_or_default()),
                };
            }
            n.msap = MsapId::hash([c.value], [p.value]);
        }
        // The name of the port's own VLAN, wherever in the frame the name and the ID come
        // (optional TLVs may be in any order).
        if let Some(vid) = n.port_vlan {
            let mut name = Text::default();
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

    /// Which device and port this is, in a form that can be compared with your own.
    pub fn msap_id(&self) -> MsapId {
        self.msap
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
            && match (self.port_vlan, other.port_vlan) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
    }
}

/// Which port of which device: a 64-bit hash of a whole chassis ID and port ID, subtypes included
/// (the standard's "MSAP identifier", 9.2.7.7.1). It is the same for the IDs you build a frame with
/// and for the [`Neighbor`] read from that frame.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct MsapId(u64);

impl MsapId {
    /// The identifier of the port that sends frames with these two IDs. An ID over 255 bytes is cut,
    /// as [`Builder`](crate::Builder) does.
    pub fn new(chassis: ChassisId, port: PortId) -> Self {
        let (c_family, c) = chassis.parts();
        let (p_family, p) = port.parts();
        Self::hash(
            [&[chassis.subtype().number()], c_family, cut(c)],
            [&[port.subtype().number()], p_family, cut(p)],
        )
    }
    /// FNV-1a over both identifier TLVs' values (subtype octet first), each in one or more pieces,
    /// with the chassis ID's length mixed in so the boundary between the two can't shift unnoticed.
    fn hash<const N: usize>(chassis: [&[u8]; N], port: [&[u8]; N]) -> Self {
        let mut h = 0xCBF2_9CE4_8422_2325u64;
        let mut eat = |b: u8| {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        };
        let len: usize = chassis.iter().map(|piece| piece.len()).sum();
        eat(len as u8);
        eat((len >> 8) as u8);
        for piece in chassis.iter().chain(&port) {
            for &b in *piece {
                eat(b);
            }
        }
        MsapId(h)
    }
}
/// The part of an ID that fits in a frame.
fn cut(id: &[u8]) -> &[u8] {
    id.get(..255).unwrap_or(id)
}

/// `aa:bb:cc:dd:ee:ff`
fn mac_text(mac: [u8; 6]) -> Text<ID_LEN> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut t = Text::default();
    for (i, &b) in mac.iter().enumerate() {
        if i > 0 {
            t.push(b":");
        }
        t.push(&[HEX[(b >> 4) as usize], HEX[(b & 15) as usize]]);
    }
    t
}
/// `192.0.2.1`
fn ipv4_text(ip: [u8; 4]) -> Text<ID_LEN> {
    let mut t = Text::default();
    for (i, &b) in ip.iter().enumerate() {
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
    t
}
