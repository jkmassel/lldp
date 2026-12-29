//! Writing a frame.
use crate::{
    AddressFamily, ChassisIdSubtype, Error, Frame, InterfaceNumbering, MauType, PortIdSubtype,
    autoneg, capability, dot1, dot3, kind, oui,
};
use crate::{ETHERTYPE, HEADER_LEN, MAX_LLDPDU_LEN, MIN_FRAME_LEN, NEAREST_BRIDGE};

/// Writes an LLDP frame into a caller-supplied buffer.
///
/// Add Chassis ID, Port ID and Time To Live first, in that order, then anything else, then call
/// [`finish`](Builder::finish), which appends the End TLV, pads to the 60-byte minimum and
/// checks the result against the standard's rules for what may be sent. Running out of buffer
/// is remembered and reported by `finish`, so the calls can be chained without checking each.
pub struct Builder<'a> {
    buf: &'a mut [u8],
    len: usize,
    overflow: bool,
}

impl<'a> Builder<'a> {
    /// A frame from `source` to the nearest-bridge group address.
    pub fn new(buf: &'a mut [u8], source: [u8; 6]) -> Self {
        Self::new_to(buf, NEAREST_BRIDGE, source)
    }
    /// A frame from `source` to a destination of the caller's choice.
    pub fn new_to(buf: &'a mut [u8], destination: [u8; 6], source: [u8; 6]) -> Self {
        let mut b = Builder {
            buf,
            len: 0,
            overflow: false,
        };
        b.put(&destination);
        b.put(&source);
        b.put(&ETHERTYPE);
        b
    }
    fn put(&mut self, s: &[u8]) {
        match self
            .buf
            .get_mut(self.len..)
            .and_then(|rest| rest.get_mut(..s.len()))
        {
            Some(room) => {
                for (to, from) in room.iter_mut().zip(s) {
                    *to = *from;
                }
                self.len += s.len();
            }
            None => self.overflow = true,
        }
    }
    /// Any TLV: its type number and its value, given as pieces that are written one after another.
    pub fn tlv(&mut self, kind: u8, parts: &[&[u8]]) -> &mut Self {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        if len > 511 || kind > 127 {
            self.overflow = true;
            return self;
        }
        self.put(&(((kind as u16) << 9) | len as u16).to_be_bytes());
        for p in parts {
            self.put(p);
        }
        self
    }
    fn text(&mut self, kind: u8, s: &[u8]) -> &mut Self {
        self.tlv(kind, &[&s[..s.len().min(255)]])
    }

    /// Chassis ID: which device this is. An `id` over 255 bytes is cut.
    pub fn chassis_id(&mut self, subtype: ChassisIdSubtype, id: &[u8]) -> &mut Self {
        self.tlv(
            kind::CHASSIS_ID,
            &[&[subtype.number()], &id[..id.len().min(255)]],
        )
    }
    /// Chassis ID, as a MAC address.
    pub fn chassis_mac(&mut self, mac: [u8; 6]) -> &mut Self {
        self.chassis_id(ChassisIdSubtype::MacAddress, &mac)
    }
    /// Port ID: which of the device's ports this is. An `id` over 255 bytes is cut.
    pub fn port_id(&mut self, subtype: PortIdSubtype, id: &[u8]) -> &mut Self {
        self.tlv(
            kind::PORT_ID,
            &[&[subtype.number()], &id[..id.len().min(255)]],
        )
    }
    /// Port ID, as a MAC address.
    pub fn port_mac(&mut self, mac: [u8; 6]) -> &mut Self {
        self.port_id(PortIdSubtype::MacAddress, &mac)
    }
    /// Seconds the receiver should keep this information; 0 tells it to forget us now.
    pub fn ttl(&mut self, seconds: u16) -> &mut Self {
        self.tlv(kind::TTL, &[&seconds.to_be_bytes()])
    }
    /// Port Description. Longer text than 255 bytes is cut.
    pub fn port_description(&mut self, s: &[u8]) -> &mut Self {
        self.text(kind::PORT_DESCRIPTION, s)
    }
    /// System Name. Longer text than 255 bytes is cut.
    pub fn system_name(&mut self, s: &[u8]) -> &mut Self {
        self.text(kind::SYSTEM_NAME, s)
    }
    /// System Description. Longer text than 255 bytes is cut.
    pub fn system_description(&mut self, s: &[u8]) -> &mut Self {
        self.text(kind::SYSTEM_DESCRIPTION, s)
    }
    /// System Capabilities: what the device can do and what of that is on, as bits from
    /// [`crate::capability`].
    pub fn capabilities(&mut self, supported: u16, enabled: u16) -> &mut Self {
        self.tlv(
            kind::CAPABILITIES,
            &[&supported.to_be_bytes(), &enabled.to_be_bytes()],
        )
    }
    /// An end station that does nothing else.
    pub fn station_only(&mut self) -> &mut Self {
        self.capabilities(capability::STATION_ONLY, capability::STATION_ONLY)
    }
    /// A management address of `family` on the interface with ifIndex `if_index` (no OID).
    fn management(&mut self, family: AddressFamily, address: &[u8], if_index: u32) -> &mut Self {
        // the address string's length counts the family octet
        let head = [address.len() as u8 + 1, family.number()];
        self.tlv(
            kind::MANAGEMENT_ADDRESS,
            &[
                &head,
                address,
                &[InterfaceNumbering::IfIndex.number()],
                &if_index.to_be_bytes(),
                &[0],
            ],
        )
    }
    /// An IPv4 management address on interface `if_index` (no OID).
    pub fn management_ipv4(&mut self, ip: [u8; 4], if_index: u32) -> &mut Self {
        self.management(AddressFamily::Ipv4, &ip, if_index)
    }
    /// The MAC address as the management address ("all 802"): what a station should send
    /// while it has no other address (8.5.9.4).
    pub fn management_mac(&mut self, mac: [u8; 6], if_index: u32) -> &mut Self {
        self.management(AddressFamily::All802, &mac, if_index)
    }
    /// An organisationally specific TLV: subtypes of the standard sets are in [`crate::dot1`]
    /// and [`crate::dot3`].
    pub fn org(&mut self, oui: [u8; 3], subtype: u8, data: &[u8]) -> &mut Self {
        self.tlv(kind::ORG, &[&oui, &[subtype], data])
    }
    /// IEEE 802.1 Port VLAN ID.
    pub fn port_vlan_id(&mut self, vlan: u16) -> &mut Self {
        self.org(oui::IEEE_8021, dot1::PORT_VLAN_ID, &vlan.to_be_bytes())
    }
    /// IEEE 802.3 MAC/PHY configuration/status: whether the PHY negotiates, what it
    /// advertises (bits from [`crate::pmd`]), and the mode the link is in.
    pub fn mac_phy(
        &mut self,
        autoneg_supported: bool,
        autoneg_enabled: bool,
        pmd_caps: u16,
        mau_type: MauType,
    ) -> &mut Self {
        let negotiation = if autoneg_supported {
            autoneg::SUPPORTED
        } else {
            0
        } | if autoneg_enabled { autoneg::ENABLED } else { 0 };
        let c = pmd_caps.to_be_bytes();
        let m = mau_type.number().to_be_bytes();
        self.org(
            oui::IEEE_8023,
            dot3::MAC_PHY,
            &[negotiation, c[0], c[1], m[0], m[1]],
        )
    }
    /// IEEE 802.3 Maximum Frame Size.
    pub fn max_frame_size(&mut self, bytes: u16) -> &mut Self {
        self.org(oui::IEEE_8023, dot3::MAX_FRAME_SIZE, &bytes.to_be_bytes())
    }

    /// Close the frame; returns its length.
    ///
    /// # Errors
    ///
    /// - `NoSpace`: something didn't fit the buffer, or the TLVs exceed 1500 octets;
    /// - `MissingMandatory`: the first three TLVs aren't Chassis ID, Port ID, Time To Live;
    /// - `Duplicate`: a TLV that may appear only once was added twice (the mandatory three,
    ///   System Name, System Description, System Capabilities, or the same management address);
    /// - `ShutdownNotEmpty`: a time-to-live of 0 followed by anything;
    /// - `BadTlv`: a TLV added with [`tlv`](Builder::tlv) or [`org`](Builder::org) is too short for its type.
    pub fn finish(&mut self) -> Result<usize, Error> {
        self.tlv(kind::END, &[]);
        if self.overflow || self.len - HEADER_LEN > MAX_LLDPDU_LEN {
            return Err(Error::NoSpace);
        }
        while !self.overflow && self.len < MIN_FRAME_LEN {
            self.put(&[0]);
        }
        if self.overflow {
            return Err(Error::NoSpace);
        }
        let frame = Frame::new(self.buf.get(..self.len).unwrap_or_default())?;
        let ttl = frame.validate()?;
        // What validation on receipt doesn't cover: TLVs the standard allows once per frame,
        // and a shutdown frame carrying more than the mandatory three.
        for (i, t) in frame.tlvs().enumerate() {
            let Ok(t) = t else { break };
            if t.kind == kind::END {
                break;
            }
            if i >= 3 && ttl == 0 {
                return Err(Error::ShutdownNotEmpty);
            }
            let once = matches!(
                t.kind,
                kind::SYSTEM_NAME | kind::SYSTEM_DESCRIPTION | kind::CAPABILITIES
            );
            // (a management address: its length, and that many bytes after it)
            fn address(v: &[u8]) -> Option<&[u8]> {
                v.get(..=*v.first()? as usize)
            }
            for later in frame.tlvs().skip(i + 1) {
                let Ok(later) = later else { break };
                if later.kind != t.kind {
                    continue;
                }
                if once {
                    return Err(Error::Duplicate(t.kind));
                }
                // 8.5.9.9 d): the same management address must not be sent twice
                if t.kind == kind::MANAGEMENT_ADDRESS
                    && let (Some(a), Some(b)) = (address(t.value), address(later.value))
                    && a == b
                {
                    return Err(Error::Duplicate(t.kind));
                }
            }
        }
        Ok(self.len)
    }
}
