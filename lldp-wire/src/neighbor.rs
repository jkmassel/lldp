//! A fixed-size summary of one received frame.
use crate::codes::{ChassisIdSubtype, PortIdSubtype};
use crate::{ChassisId, DllPower, Error, Frame, OrgTlv, PortId, Tlv, mdi_power};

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
    /// Replace the text with a text TLV's. Some senders, such as Extreme, include the terminating
    /// NUL in the value.
    fn set(&mut self, mut s: &[u8]) {
        while let [rest @ .., 0] = s {
            s = rest;
        }
        *self = Self::default(); // the unused bytes are 0, so that equal texts compare equal
        self.push(s);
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
        let room = self.bytes.get_mut(self.len as usize..).unwrap_or_default();
        let n = s.len().min(room.len()).min(255 - self.len as usize);
        if let (Some(to), Some(from)) = (room.get_mut(..n), s.get(..n)) {
            to.copy_from_slice(from);
            self.len += n as u8;
        }
    }
}

/// The longest chassis ID, port ID, name or description that the standard allows, in bytes.
pub const MAX_TEXT_LEN: usize = 255;
/// Bytes kept of a VLAN's name: all the standard allows.
pub const VLAN_NAME_LEN: usize = 32;

/// What the device at the other end of the cable says about itself and about our port.
/// Everything is copied out of the frame, so this can be kept after the frame is gone.
///
/// `TEXT` is the most bytes to keep of each ID, name and description. The default keeps all that the
/// standard allows, which makes a `Neighbor` about 1.4 KB. If that is too much, make a shorter one
/// with [`Neighbor::from_frame_cut`]: a `Neighbor<64>` is 392 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Neighbor<const TEXT: usize = MAX_TEXT_LEN> {
    /// Which device this is. A MAC address is written `aa:bb:cc:dd:ee:ff`, and an IPv4 address
    /// `192.0.2.1`. Anything else is the bytes sent, which may not be text.
    pub chassis_id: Text<TEXT>,
    /// Which of its ports this is, in the same form. On a switch, this is its name for the port
    /// we are plugged into.
    pub port_id: Text<TEXT>,
    /// Seconds this stays valid from when it was received; 0 = the sender is stopping.
    pub ttl: u16,
    /// The sender's description of the port; empty if it sent nothing.
    pub port_description: Text<TEXT>,
    /// The device's name; empty if it sent none.
    pub system_name: Text<TEXT>,
    /// What the device is, often its model and software version; empty if it sent nothing.
    pub system_description: Text<TEXT>,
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
    /// How much power is asked for and allowed over PoE, if the sender says.
    pub power: Option<DllPower>,
    /// The sender also sent the fields for PoE types 3 and 4: it is one of those itself. To read them,
    /// see [`OrgTlv::PowerViaMdi`](crate::OrgTlv).
    pub power_ext: bool,
    /// The text above may be cut to `TEXT` bytes, but the standard identifies a neighbour by its whole
    /// chassis ID and port ID.
    msap: MsapId,
}

impl Neighbor {
    /// Summarise a frame, keeping all of its text.
    ///
    /// # Errors
    ///
    /// Those of [`Frame::validate`].
    pub fn from_frame(frame: &Frame) -> Result<Neighbor, Error> {
        Self::from_frame_cut(frame)
    }
    /// Summarise a raw Ethernet frame, keeping all of its text.
    ///
    /// # Errors
    ///
    /// Those of [`Frame::new`] and [`Frame::validate`].
    pub fn parse(bytes: &[u8]) -> Result<Neighbor, Error> {
        Self::from_frame(&Frame::new(bytes)?)
    }
}

impl<const TEXT: usize> Neighbor<TEXT> {
    /// Summarise a frame, keeping at most `TEXT` bytes of each ID, name and description:
    /// `Neighbor::<64>::from_frame_cut(&frame)`. `TEXT` can be up to 255. A MAC address needs 17.
    ///
    /// Optional TLVs that the standard says to discard are left out: those in
    /// error, too long, or cut off by the end of the frame. So is everything after a time-to-live
    /// of zero, or after a Management Address TLV of the wrong length.
    ///
    /// # Errors
    ///
    /// Those of [`Frame::validate`].
    pub fn from_frame_cut(frame: &Frame) -> Result<Self, Error> {
        const { assert!(TEXT <= MAX_TEXT_LEN) };
        let mut n = Neighbor::default();
        // The identity comes from the first two TLVs, which validation has checked.
        let mut ids = frame.tlvs();
        let (chassis, port) = (ids.next(), ids.next());
        let mut names = false; // whether any VLAN is named
        let ttl = frame.walk(&mut |tlv| match tlv {
            Tlv::PortDescription(s) => n.port_description.set(s),
            Tlv::SystemName(s) => n.system_name.set(s),
            Tlv::SystemDescription(s) => n.system_description.set(s),
            Tlv::ManagementAddress(m) => {
                if n.management_ip.is_none() {
                    n.management_ip = m.ipv4().filter(|ip| *ip != [0; 4]);
                }
            }
            Tlv::Org(org) => match org.decode() {
                OrgTlv::PortVlanId(v) => n.port_vlan = (v != 0).then_some(v),
                OrgTlv::MaxFrameSize(s) => n.max_frame_size = (s != 0).then_some(s),
                OrgTlv::PowerViaMdi {
                    support, dll, ext, ..
                } => {
                    n.power_sourcing = support & mdi_power::PSE != 0;
                    (n.power, n.power_ext) = (dll, ext.is_some());
                }
                OrgTlv::VlanName { .. } => names = true,
                _ => {}
            },
            _ => {}
        })?;
        n.ttl = ttl;
        if let (Some(Ok(c)), Some(Ok(p))) = (chassis, port) {
            const CHASSIS_MAC: u8 = ChassisIdSubtype::MacAddress.number();
            const CHASSIS_NET: u8 = ChassisIdSubtype::NetworkAddress.number();
            const PORT_MAC: u8 = PortIdSubtype::MacAddress.number();
            const PORT_NET: u8 = PortIdSubtype::NetworkAddress.number();
            n.chassis_id.push_id(c.value, CHASSIS_MAC, CHASSIS_NET);
            n.port_id.push_id(p.value, PORT_MAC, PORT_NET);
            n.msap = MsapId::hash([c.value], [p.value]);
        }
        // The name of the port's own VLAN, wherever in the frame the name and the ID come
        // (optional TLVs may be in any order).
        if let Some(vid) = n.port_vlan.filter(|_| names) {
            let name = &mut n.port_vlan_name;
            let _ = frame.walk(&mut |tlv| {
                if let Tlv::Org(org) = tlv
                    && let OrgTlv::VlanName { vlan, name: text } = org.decode()
                    && vlan == vid
                    && name.is_empty()
                {
                    name.set(text);
                }
            });
        }
        Ok(n)
    }
    /// Which device and port this is, in a form that can be compared with your own.
    pub fn msap_id(&self) -> MsapId {
        self.msap
    }

    /// Whether both are the same device and port. Use this to follow one neighbour when several
    /// are heard. It compares a 64-bit hash of the whole chassis and port IDs, and the text kept
    /// of each.
    pub fn same_port(&self, other: &Self) -> bool {
        self.msap == other.msap
            && self.chassis_id == other.chassis_id
            && self.port_id == other.port_id
    }
    /// Whether both are the same device and port, with no sign that the port's VLAN changed: they
    /// give the same port VLAN, or at least one of them gives none. (A missing VLAN TLV doesn't
    /// mean a move: the sender may not send one, or the frame may have been cut short, which the
    /// standard still accepts.)
    pub fn same_attachment(&self, other: &Self) -> bool {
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

impl<const N: usize> Text<N> {
    /// Add an ID as text. `value` is its subtype and then the ID. `mac` and `net` are the subtypes
    /// of a MAC address and a network address, which differ between chassis and port IDs.
    fn push_id(&mut self, value: &[u8], mac: u8, net: u8) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        match value {
            // `aa:bb:cc:dd:ee:ff`
            [subtype, id @ ..] if *subtype == mac && id.len() == 6 => {
                let mut text = [b':'; 17];
                for (to, &b) in text.chunks_mut(3).zip(id) {
                    if let [high, low, ..] = to {
                        (*high, *low) = (HEX[(b >> 4) as usize], HEX[(b & 15) as usize]);
                    }
                }
                self.push(&text);
            }
            // `192.0.2.1`
            [subtype, 1, ip @ ..] if *subtype == net && ip.len() == 4 => {
                for (i, &b) in ip.iter().enumerate() {
                    if i > 0 {
                        self.push(b".");
                    }
                    if b >= 100 {
                        self.push(&[b'0' + b / 100]);
                    }
                    if b >= 10 {
                        self.push(&[b'0' + b / 10 % 10]);
                    }
                    self.push(&[b'0' + b % 10]);
                }
            }
            [_, id @ ..] => self.push(id),
            [] => {}
        }
    }
}
