//! Writing a frame.
use crate::{
    AddressFamily, AutoNeg, ChassisId, Error, Frame, InterfaceNumbering, MauType, PortId,
    Supported, Tlv, VlanId, capability, dot1, dot3, kind, oui,
};
use crate::{ETHERTYPE, HEADER_LEN, MAX_LLDPDU_LEN, MIN_FRAME_LEN, NEAREST_BRIDGE};

/// Writes an LLDP frame into a caller-supplied buffer.
///
/// Add Chassis ID, Port ID and Time To Live first, in that order, then anything else, then call
/// [`finish`](Builder::finish), which adds the End TLV and pads the frame to the 60-byte minimum.
/// You can chain the calls without checking each one: `finish` reports it if the buffer was too
/// small.
///
/// `finish` checks the order of the TLVs, the ones that may not repeat, the size, and that receivers
/// won't discard any TLV this crate knows. It doesn't check what follows an End TLV that you add
/// yourself with [`tlv`](Builder::tlv). Receivers ignore that too.
pub struct Builder<'a> {
    buf: &'a mut [u8],
    len: usize,
    overflow: bool,
    ended: bool, // the End TLV has been written
}

impl<'a> Builder<'a> {
    /// A frame from `source` to the nearest-bridge group address.
    pub fn new(buf: &'a mut [u8], source: [u8; 6]) -> Self {
        Self::new_to(buf, NEAREST_BRIDGE, source)
    }
    /// A frame from `source` to another destination.
    pub fn new_to(buf: &'a mut [u8], destination: [u8; 6], source: [u8; 6]) -> Self {
        let mut b = Builder {
            buf,
            len: 0,
            overflow: false,
            ended: false,
        };
        b.put(&destination);
        b.put(&source);
        b.put(&ETHERTYPE);
        b
    }
    /// Write the frame a device sends before it stops, and return its length. It tells the other end
    /// to forget the device now. `chassis` and `port` must be the ones in its other frames.
    ///
    /// # Errors
    ///
    /// Those of [`finish`](Builder::finish).
    pub fn shutdown(
        buf: &mut [u8],
        source: [u8; 6],
        chassis: ChassisId,
        port: PortId,
    ) -> Result<usize, Error> {
        Self::shutdown_to(buf, NEAREST_BRIDGE, source, chassis, port)
    }
    /// The same, to another destination.
    ///
    /// # Errors
    ///
    /// Those of [`finish`](Builder::finish).
    pub fn shutdown_to(
        buf: &mut [u8],
        destination: [u8; 6],
        source: [u8; 6],
        chassis: ChassisId,
        port: PortId,
    ) -> Result<usize, Error> {
        Builder::new_to(buf, destination, source)
            .chassis_id(chassis)
            .port_id(port)
            .ttl(0)
            .finish()
    }
    fn put(&mut self, s: &[u8]) {
        match self
            .buf
            .get_mut(self.len..)
            .and_then(|rest| rest.get_mut(..s.len()))
        {
            Some(room) => {
                room.copy_from_slice(s);
                self.len += s.len();
            }
            None => self.overflow = true,
        }
    }
    /// Any TLV: its type number, and its value in one or more pieces, which are written in order.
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

    fn id(&mut self, kind: u8, subtype: u8, (family, value): (&[u8], &[u8])) -> &mut Self {
        self.tlv(kind, &[&[subtype], family, &value[..value.len().min(255)]])
    }
    /// Chassis ID: which device this is. An ID over 255 bytes is cut.
    pub fn chassis_id(&mut self, id: ChassisId) -> &mut Self {
        self.id(kind::CHASSIS_ID, id.subtype().number(), id.parts())
    }
    /// Chassis ID, as a MAC address.
    pub fn chassis_mac(&mut self, mac: [u8; 6]) -> &mut Self {
        self.chassis_id(ChassisId::Mac(mac))
    }
    /// Port ID: which of the device's ports this is. An ID over 255 bytes is cut.
    pub fn port_id(&mut self, id: PortId) -> &mut Self {
        self.id(kind::PORT_ID, id.subtype().number(), id.parts())
    }
    /// Port ID, as a MAC address.
    pub fn port_mac(&mut self, mac: [u8; 6]) -> &mut Self {
        self.port_id(PortId::Mac(mac))
    }
    /// Seconds the receiver should keep this information; 0 tells it to forget us now:
    /// use [`shutdown`](Builder::shutdown) for that, because no optional TLV may follow.
    pub fn ttl(&mut self, seconds: u16) -> &mut Self {
        self.tlv(kind::TTL, &[&seconds.to_be_bytes()])
    }
    /// Port Description. Text over 255 bytes is cut.
    pub fn port_description(&mut self, s: &[u8]) -> &mut Self {
        self.text(kind::PORT_DESCRIPTION, s)
    }
    /// System Name. Text over 255 bytes is cut.
    pub fn system_name(&mut self, s: &[u8]) -> &mut Self {
        self.text(kind::SYSTEM_NAME, s)
    }
    /// System Description. Text over 255 bytes is cut.
    pub fn system_description(&mut self, s: &[u8]) -> &mut Self {
        self.text(kind::SYSTEM_DESCRIPTION, s)
    }
    /// System Capabilities: what the device can do, and which of those functions are on. Leave out
    /// what it can't do.
    ///
    /// ```
    /// use lldp_wire::{Builder, Capability::*, Supported::*};
    /// # let mac = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];
    /// # let mut buf = [0; 60];
    /// # let mut frame = Builder::new(&mut buf, mac);
    /// # frame.chassis_mac(mac).port_mac(mac).ttl(120);
    /// // a switch that can also route, with routing turned off
    /// frame.capabilities([Enabled(Bridge), Disabled(Router)]);
    /// # frame.finish().unwrap();
    /// ```
    ///
    /// For a list kept in a slice, pass `list.iter().copied()`. If a capability is listed as both, it
    /// is sent as enabled. To send bits as they are, such as
    /// ones received from another device, use [`tlv`](Builder::tlv) with
    /// [`kind::CAPABILITIES`](crate::kind::CAPABILITIES).
    pub fn capabilities(&mut self, list: impl IntoIterator<Item = Supported>) -> &mut Self {
        let (mut supported, mut enabled) = (0, 0);
        for item in list {
            match item {
                Supported::Enabled(c) => {
                    supported |= c.bit();
                    enabled |= c.bit();
                }
                Supported::Disabled(c) => supported |= c.bit(),
            }
        }
        self.capability_bits(supported, enabled)
    }
    fn capability_bits(&mut self, supported: u16, enabled: u16) -> &mut Self {
        self.tlv(
            kind::CAPABILITIES,
            &[&supported.to_be_bytes(), &enabled.to_be_bytes()],
        )
    }
    /// System Capabilities for a device that is only an end station: not a switch, a router or an
    /// access point.
    pub fn station_only(&mut self) -> &mut Self {
        self.capability_bits(capability::STATION_ONLY, capability::STATION_ONLY)
    }
    /// A management address of `family` (no OID).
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
    /// An IPv4 management address. `if_index` is the device's own number for the network interface
    /// that has the address (SNMP's `ifIndex`). With only one interface, use 1.
    pub fn management_ipv4(&mut self, ip: [u8; 4], if_index: u32) -> &mut Self {
        self.management(AddressFamily::Ipv4, &ip, if_index)
    }
    /// An IPv6 management address. For `if_index`, see
    /// [`management_ipv4`](Builder::management_ipv4). To give several addresses, call these methods
    /// once for each.
    pub fn management_ipv6(&mut self, ip: [u8; 16], if_index: u32) -> &mut Self {
        self.management(AddressFamily::Ipv6, &ip, if_index)
    }
    /// The MAC address as the management address ("all 802"). The standard says to send this while
    /// the device has no other address (8.5.9.4). For `if_index`, see
    /// [`management_ipv4`](Builder::management_ipv4).
    pub fn management_mac(&mut self, mac: [u8; 6], if_index: u32) -> &mut Self {
        self.management(AddressFamily::All802, &mac, if_index)
    }
    /// An organisationally specific TLV. The IEEE subtypes are in [`crate::dot1`] and
    /// [`crate::dot3`].
    pub fn org(&mut self, oui: [u8; 3], subtype: u8, data: &[u8]) -> &mut Self {
        self.tlv(kind::ORG, &[&oui, &[subtype], data])
    }
    /// IEEE 802.1 Port VLAN ID: the VLAN of frames without a VLAN tag.
    pub fn port_vlan_id(&mut self, vlan: VlanId) -> &mut Self {
        self.org(
            oui::IEEE_8021,
            dot1::PORT_VLAN_ID,
            &vlan.get().to_be_bytes(),
        )
    }
    /// IEEE 802.1 Port VLAN ID, saying that the port has none.
    pub fn no_port_vlan_id(&mut self) -> &mut Self {
        self.org(oui::IEEE_8021, dot1::PORT_VLAN_ID, &[0, 0])
    }
    /// IEEE 802.3 MAC/PHY configuration/status: whether the PHY negotiates, what it
    /// advertises (bits from [`crate::pmd`]), and the mode the link is in.
    pub fn mac_phy(&mut self, autoneg: AutoNeg, pmd_caps: u16, mau_type: MauType) -> &mut Self {
        let c = pmd_caps.to_be_bytes();
        let m = mau_type.number().to_be_bytes();
        self.org(
            oui::IEEE_8023,
            dot3::MAC_PHY,
            &[autoneg.bits(), c[0], c[1], m[0], m[1]],
        )
    }
    /// IEEE 802.3 Maximum Frame Size.
    pub fn max_frame_size(&mut self, bytes: u16) -> &mut Self {
        self.org(oui::IEEE_8023, dot3::MAX_FRAME_SIZE, &bytes.to_be_bytes())
    }

    /// Finish the frame without checking its TLVs, and return its length. Use this to test how other
    /// software handles a bad frame, also after [`finish`](Builder::finish) has refused it. For
    /// anything else, use `finish`.
    ///
    /// # Errors
    ///
    /// `NoSpace`, as for `finish`.
    pub fn finish_without_checks(&mut self) -> Result<usize, Error> {
        if !self.ended {
            self.tlv(kind::END, &[]);
            self.ended = true;
        }
        if self.overflow || self.len - HEADER_LEN > MAX_LLDPDU_LEN {
            return Err(Error::NoSpace);
        }
        if self.len < MIN_FRAME_LEN {
            let padding = self.buf.get_mut(self.len..MIN_FRAME_LEN);
            padding.ok_or(Error::NoSpace)?.fill(0);
            self.len = MIN_FRAME_LEN;
        }
        Ok(self.len)
    }

    /// Finish the frame and return its length. Add nothing after this: receivers stop reading at
    /// the End TLV.
    ///
    /// # Errors
    ///
    /// - `NoSpace`: the buffer is too small (every frame needs at least 60 bytes), a value is over
    ///   511 octets, a type number is over 127, or the TLVs exceed 1500 octets;
    /// - `MissingMandatory`: the first three TLVs aren't Chassis ID, Port ID, Time To Live, or one
    ///   of them has a length the standard doesn't allow (an empty ID, for example);
    /// - `Duplicate`: a TLV that may appear only once was added twice (the mandatory three,
    ///   System Name, System Description, System Capabilities, or the same management address);
    /// - `ShutdownNotEmpty`: a time-to-live of 0 followed by another TLV;
    /// - `BadTlv`: a TLV added with [`tlv`](Builder::tlv) or [`org`](Builder::org) is too
    ///   short for its type, or holds a management address of a length the standard doesn't allow;
    /// - `InvalidTlv`: a TLV added with one of those two contradicts itself, is too long for its
    ///   type (a name over 255 octets, for example), or holds a value the standard doesn't allow;
    /// - `BadLength`: a Management Address TLV added with `tlv` has octets left over.
    pub fn finish(&mut self) -> Result<usize, Error> {
        self.finish_without_checks()?;
        let frame = Frame::new(self.buf.get(..self.len).unwrap_or_default())?;
        let ttl = frame.validate()?;
        // What validation on receipt doesn't refuse: TLVs that a receiver discards, TLVs the
        // standard allows once per frame, and a shutdown frame with more than the mandatory three.
        let mut rest = frame.tlvs();
        let _ = (rest.next(), rest.next(), rest.next()); // the mandatory three
        while let Some(Ok(t)) = rest.next() {
            if t.kind == kind::END {
                break;
            }
            if ttl == 0 {
                return Err(Error::ShutdownNotEmpty);
            }
            if let Tlv::Org(org) = t.decode_optional()?
                && org.is_in_error()
            {
                return Err(Error::InvalidTlv(t.kind));
            }
            let once = matches!(
                t.kind,
                kind::SYSTEM_NAME | kind::SYSTEM_DESCRIPTION | kind::CAPABILITIES
            );
            // (a management address: its length, and that many bytes after it)
            fn address(v: &[u8]) -> Option<&[u8]> {
                v.get(..=*v.first()? as usize)
            }
            if !once && t.kind != kind::MANAGEMENT_ADDRESS {
                continue;
            }
            for later in rest.clone() {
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
