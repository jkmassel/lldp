//! Behaviour on specific frames: three from real devices, and hand-made edge cases.
mod common;
use common::{EERO, M4250_ACCESS, M4250_TRUNK, unhex};
use lldp_wire::*;

fn s(t: &[u8]) -> &str {
    std::str::from_utf8(t).unwrap()
}

#[test]
fn m4250_access_port() {
    let n = Neighbor::parse(&unhex(M4250_ACCESS)).unwrap();
    assert_eq!(s(n.chassis_id.as_bytes()), "54:07:7d:c0:de:9d");
    assert_eq!(s(n.port_id.as_bytes()), "0/34");
    assert_eq!(n.ttl, 120);
    assert_eq!(s(n.port_description.as_bytes()), "0/34");
    assert_eq!(s(n.system_name.as_bytes()), "LAB-SWITCH");
    assert_eq!(
        s(n.system_description.as_bytes()),
        "M4250-40G8XF-PoE+ 40x1G PoE+ 960W and 8xSFP+ Managed Switch, 13.0.5.20, 1.0.0.12"
    );
    assert_eq!(n.management_ip, Some([203, 0, 113, 202]));
    assert_eq!(
        (n.port_vlan, s(n.port_vlan_name.as_bytes())),
        (Some(5), "VLAN0005")
    );
    assert_eq!((n.max_frame_size, n.power_sourcing), (Some(9216), true));
}

#[test]
fn m4250_trunk_port() {
    let n = Neighbor::parse(&unhex(M4250_TRUNK)).unwrap();
    assert_eq!(s(n.port_id.as_bytes()), "0/40");
    assert_eq!(
        (n.port_vlan, s(n.port_vlan_name.as_bytes())),
        (Some(1), "VLAN0001")
    ); // of the nine listed, the port's own
    let access = Neighbor::parse(&unhex(M4250_ACCESS)).unwrap();
    assert!(!n.same_port(&access)); // same switch, different port
    assert_eq!(n.chassis_id, access.chassis_id);
    // the typed view sees all nine VLAN names
    let bytes = unhex(M4250_TRUNK);
    let names = Frame::new(&bytes).unwrap().tlvs()
        .filter(|t| matches!(t.unwrap().decode(), Ok(Tlv::Org(o)) if matches!(o.decode(), OrgTlv::VlanName { .. }))).count();
    assert_eq!(names, 9);
}

#[test]
fn eero_router() {
    let n = Neighbor::parse(&unhex(EERO)).unwrap();
    assert_eq!(s(n.chassis_id.as_bytes()), "3c:5c:f1:c0:de:00");
    assert_eq!(s(n.port_id.as_bytes()), "2"); // "locally assigned" text
    assert_eq!(s(n.system_name.as_bytes()), "eero");
    assert_eq!(
        s(n.system_description.as_bytes()),
        "eero 6 EXAMPLE000000000"
    );
    assert_eq!(s(n.port_description.as_bytes()), "eth0");
    assert_eq!(n.management_ip, Some([192, 168, 4, 1])); // the IPv4 one, not the IPv6 one after it
    assert_eq!(
        (
            n.port_vlan,
            n.port_vlan_name.is_empty(),
            n.max_frame_size,
            n.power_sourcing
        ),
        (None, true, None, false)
    );
    // typed view: capabilities and the link's negotiated mode (1000BASE-T full duplex)
    let bytes = unhex(EERO);
    let f = Frame::new(&bytes).unwrap();
    let tlvs: Vec<Tlv> = f.tlvs().map(|t| t.unwrap().decode().unwrap()).collect();
    assert!(tlvs.contains(&Tlv::Capabilities {
        supported: 0x009C,
        enabled: 0x001C
    }));
    assert!(tlvs.iter().any(|t| matches!(t, Tlv::Org(o) if o.decode() == OrgTlv::MacPhy { autoneg: autoneg::SUPPORTED | autoneg::ENABLED, pmd_caps: 0x6CC1, mau_type: MauType::Base1000TFull })));
    assert_eq!(tlvs.last(), Some(&Tlv::End));
    assert_eq!(
        (f.source(), f.destination()),
        ([0x3C, 0x5C, 0xF1, 0xC0, 0xDE, 0x00], NEAREST_BRIDGE)
    );
}

#[test]
fn a_vlan_move_changes_the_attachment_but_not_the_port() {
    let before = Neighbor::parse(&unhex(M4250_ACCESS)).unwrap();
    let moved = Neighbor::parse(&unhex(
        &M4250_ACCESS.replace("fe060080c2010005", "fe060080c2010007"),
    ))
    .unwrap();
    assert_eq!(moved.port_vlan, Some(7));
    assert!(moved.port_vlan_name.is_empty()); // the frame still only names VLAN 5
    assert!(moved.same_port(&before) && !moved.same_attachment(&before));
    assert!(before.same_attachment(&Neighbor::parse(&unhex(M4250_ACCESS)).unwrap()));
    // a frame without the VLAN TLV (here: cut off before it) says nothing about the VLAN either way
    let cut = Neighbor::parse(&unhex(M4250_ACCESS)[..60]).unwrap();
    assert_eq!(cut.port_vlan, None);
    assert!(cut.same_attachment(&before) && cut.same_attachment(&moved));
    assert!(
        !Neighbor::parse(&unhex(M4250_TRUNK))
            .unwrap()
            .same_attachment(&before)
    ); // another port is another attachment
}

#[test]
fn malformed_frames_are_refused() {
    let good = unhex(M4250_ACCESS);
    assert_eq!(Frame::new(&good[..13]).err(), Some(Error::NotLldp));
    let mut f = good.clone();
    f[12] = 0x08;
    f[13] = 0x00;
    assert_eq!(Neighbor::parse(&f).err(), Some(Error::NotLldp));
    let mut f = good.clone();
    f[14] = 0x04; // first TLV is not a chassis ID
    assert_eq!(Neighbor::parse(&f).err(), Some(Error::MissingMandatory));
    let mut f = good.clone();
    f[15] = 1;
    f.truncate(17); // chassis ID with no ID in it
    assert_eq!(Neighbor::parse(&f).err(), Some(Error::MissingMandatory));
    assert_eq!(Neighbor::parse(&good[..33]).err(), Some(Error::Truncated)); // cut inside the TTL TLV
    assert_eq!(Neighbor::parse(&good[..31]).err(), Some(Error::Truncated)); // cut inside its header
    assert_eq!(
        Neighbor::parse(&good[..30]).err(),
        Some(Error::MissingMandatory)
    ); // only two of the mandatory three
    // An optional TLV cut off by the end of the frame is dropped; the ones before it stand.
    let n = Neighbor::parse(&good[..39]).unwrap(); // cut inside the port description
    assert_eq!(
        (
            n.ttl,
            n.port_description.is_empty(),
            s(n.chassis_id.as_bytes())
        ),
        (120, true, "54:07:7d:c0:de:9d")
    );
    assert_eq!(Neighbor::parse(&good[..35]), Ok(n)); // cut inside its header
    let mut f = good.clone();
    let len = f.len();
    f[len - 19] = 0xFF;
    f[len - 18] = 0xFF; // a length past the end
    let n = Neighbor::parse(&f).unwrap();
    assert_eq!(
        (
            s(n.system_name.as_bytes()),
            n.port_vlan,
            n.port_vlan_name.is_empty()
        ),
        ("LAB-SWITCH", Some(5), true)
    );
    // a frame that stops after complete TLVs, with no End TLV, is accepted
    assert_eq!(
        Neighbor::parse(&good[..good.len() - 2]).unwrap().port_vlan,
        Some(5)
    );
    // anything after the End TLV is padding and ignored
    let mut f = good.clone();
    f.extend_from_slice(&[0xFE, 0xFF, 1, 2, 3]);
    assert_eq!(Neighbor::parse(&f), Neighbor::parse(&good));
}

#[test]
fn other_id_forms_long_text_and_trailing_nuls() {
    let mut buf = [0u8; 600];
    let mut b = Builder::new(&mut buf, [2, 0, 0, 0, 0, 1]);
    b.chassis_id(ChassisId::Ipv4([10, 0, 22, 202]))
        .port_id(PortId::Mac([0xAA, 0xBB, 0xCC, 1, 2, 3]))
        .ttl(5)
        .system_name(&[b'n'; 200])
        .port_description(b"uplink\0\0")
        .system_description(b"");
    let len = b.finish().unwrap();
    let n = Neighbor::parse(&buf[..len]).unwrap();
    assert_eq!(s(n.chassis_id.as_bytes()), "10.0.22.202");
    assert_eq!(s(n.port_id.as_bytes()), "aa:bb:cc:01:02:03");
    assert_eq!(n.ttl, 5);
    assert_eq!(n.system_name.as_bytes(), [b'n'; 200]);
    assert_eq!(s(n.port_description.as_bytes()), "uplink"); // terminating NULs dropped
    assert!(n.system_description.is_empty());
}

#[test]
fn a_summary_keeps_all_text_or_as_much_as_asked() {
    let long: Vec<u8> = (0..255).map(|i| b'a' + i % 26).collect();
    let mut buf = [0u8; 1500];
    let len = Builder::new(&mut buf, [2, 0, 0, 0, 0, 1])
        .chassis_id(ChassisId::Local(&long))
        .port_id(PortId::Local(&long))
        .ttl(5)
        .port_description(&long)
        .system_name(&long)
        .system_description(&long)
        .finish()
        .unwrap();
    let frame = Frame::new(&buf[..len]).unwrap();
    fn kept<const TEXT: usize>(n: &Neighbor<TEXT>) -> [&[u8]; 5] {
        [
            n.chassis_id.as_bytes(),
            n.port_id.as_bytes(),
            n.port_description.as_bytes(),
            n.system_name.as_bytes(),
            n.system_description.as_bytes(),
        ]
    }
    let all = Neighbor::from_frame(&frame).unwrap();
    assert_eq!(kept(&all), [&long[..]; 5]);
    let cut = Neighbor::<64>::from_frame_cut(&frame).unwrap();
    assert_eq!(kept(&cut), [&long[..64]; 5]);
    let none = Neighbor::<0>::from_frame_cut(&frame).unwrap();
    assert_eq!(kept(&none), [&[][..]; 5]);
    // it is the same neighbour, whatever is kept
    assert_eq!(
        (cut.msap_id(), none.msap_id()),
        (all.msap_id(), all.msap_id())
    );
}

/// A frame from raw TLV bytes, for cases the builder (rightly) refuses to write.
fn raw_frame(tlvs: &[&[u8]]) -> Vec<u8> {
    let mut f = [
        &NEAREST_BRIDGE[..],
        &[2, 0, 0, 0, 0, 1],
        &ETHERTYPE[..],
        &[0x02, 7, 4, 2, 0, 0, 0, 0, 1],
        &[0x04, 2, 7, b'1'],
        &[0x06, 2, 0, 120],
    ]
    .concat();
    for t in tlvs {
        f.extend_from_slice(t);
    }
    f.extend_from_slice(&[0, 0]);
    f
}

#[test]
fn a_tlv_too_short_for_its_fields_invalidates_the_frame() {
    let pvid = [0xFE, 6, 0x00, 0x80, 0xC2, 1, 0, 21];
    for (short, kind) in [
        (&[0x0E, 2, 0, 1][..], kind::CAPABILITIES), // capabilities, two octets short
        (&[0x10, 6, 5, 1, 10, 0, 0, 1], kind::MANAGEMENT_ADDRESS), // no interface part
        (&[0xFE, 2, 0x00, 0x80], kind::ORG),        // no room for an OUI
        (&[0xFE, 5, 0x00, 0x80, 0xC2, 1, 5], kind::ORG),
    ] {
        // port VLAN ID, one octet short
        let f = raw_frame(&[&pvid, short]);
        assert_eq!(
            Neighbor::parse(&f).err(),
            Some(Error::BadTlv(kind)),
            "{short:02x?}"
        );
        assert_eq!(
            Frame::new(&f).unwrap().validate().err(),
            Some(Error::BadTlv(kind))
        );
        assert!(
            Builder::new(&mut [0u8; 100], [0; 6])
                .chassis_mac([0; 6])
                .port_mac([0; 6])
                .ttl(9)
                .tlv(short[0] >> 1, &[&short[2..]])
                .finish()
                .is_err()
        );
    }
}

#[test]
fn a_tlv_in_error_is_dropped_and_the_rest_kept() {
    let pvid = [0xFE, 6, 0x00, 0x80, 0xC2, 1, 0, 21];
    let long_name = [&[0x0B, 0x2C][..], &[b'n'; 300][..]].concat(); // system name of 300 octets
    for (bad, want) in [
        (
            &[0x0E, 4, 0x00, 0x04, 0x00, 0x10][..],
            Error::InvalidTlv(kind::CAPABILITIES),
        ), // router enabled, only bridge present
        (
            &[0x0E, 6, 0x00, 0x04, 0x00, 0x04, 9, 9],
            Error::InvalidTlv(kind::CAPABILITIES),
        ),
        (&long_name[..], Error::InvalidTlv(kind::SYSTEM_NAME)),
    ] {
        let f = raw_frame(&[bad, &pvid]);
        let frame = Frame::new(&f).unwrap();
        assert_eq!(
            frame.tlvs().nth(3).unwrap().unwrap().decode().err(),
            Some(want)
        );
        let n = Neighbor::from_frame(&frame).unwrap();
        assert_eq!(
            (n.ttl, n.port_vlan, n.system_name.is_empty()),
            (120, Some(21), true)
        );
    }
    // a reserved type is handed back whole and doesn't disturb anything
    let f = raw_frame(&[&[0x12, 3, 1, 2, 3], &pvid]);
    assert!(matches!(
        Frame::new(&f)
            .unwrap()
            .tlvs()
            .nth(3)
            .unwrap()
            .unwrap()
            .decode(),
        Ok(Tlv::Unknown(RawTlv {
            kind: 9,
            value: [1, 2, 3]
        }))
    ));
    assert_eq!(Neighbor::parse(&f).unwrap().port_vlan, Some(21));
    // a management address with octets left over: ignored, and nothing after it is read
    let f = raw_frame(&[
        &[0x0A, 2, b's', b'w'],
        &[0x10, 14, 5, 1, 10, 0, 0, 1, 2, 0, 0, 0, 1, 0, 9, 9],
        &pvid,
    ]);
    let n = Neighbor::parse(&f).unwrap();
    assert_eq!(
        (s(n.system_name.as_bytes()), n.management_ip, n.port_vlan),
        ("sw", None, None)
    );
    // a second chassis ID, port ID or time-to-live invalidates the frame
    for dup in [
        &[0x02, 2, 7, b'x'][..],
        &[0x04, 2, 7, b'2'],
        &[0x06, 2, 0, 60],
    ] {
        assert_eq!(
            Neighbor::parse(&raw_frame(&[&pvid, dup])).err(),
            Some(Error::Duplicate(dup[0] >> 1))
        );
    }
}

#[test]
fn a_shutdown_is_honoured_whatever_follows_it() {
    let mut f = [
        &NEAREST_BRIDGE[..],
        &[2, 0, 0, 0, 0, 1],
        &ETHERTYPE[..],
        &[0x02, 7, 4, 2, 0, 0, 0, 0, 1],
        &[0x04, 2, 7, b'1'],
        &[0x06, 2, 0, 0],
    ]
    .concat();
    f.extend_from_slice(&[0xFE, 0xFF, 1, 2, 3]); // garbage after the TTL
    let n = Neighbor::parse(&f).unwrap();
    assert_eq!((n.ttl, s(n.port_id.as_bytes())), (0, "1"));
    assert!(n.same_port(&Neighbor::parse(&raw_frame(&[])).unwrap())); // it cancels the same neighbour
}

#[test]
fn identity_uses_the_whole_identifiers() {
    let id = |kind: u8, last: u8| {
        let mut v = vec![kind << 1, 62, 7];
        v.extend_from_slice(&[b'x'; 60]);
        v.push(last);
        v
    };
    let f = |c: u8, p: u8| {
        [
            &NEAREST_BRIDGE[..],
            &[2, 0, 0, 0, 0, 1],
            &ETHERTYPE[..],
            &id(1, c),
            &id(2, p),
            &[0x06, 2, 0, 120, 0, 0],
        ]
        .concat()
    };
    let read = |c, p| {
        let f = f(c, p);
        Neighbor::<40>::from_frame_cut(&Frame::new(&f).unwrap()).unwrap()
    };
    let a = read(b'a', b'a');
    assert_eq!(a.chassis_id, read(b'b', b'a').chassis_id); // the text is equal (cut at 40)...
    assert!(!a.same_port(&read(b'b', b'a'))); // ...the neighbours are not
    assert!(!a.same_port(&read(b'a', b'b')));
    assert!(a.same_port(&read(b'a', b'a')));
}

fn ours(buf: &mut [u8], ip: [u8; 4], ttl: u16) -> Result<usize, Error> {
    let mac = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x02];
    let mut b = Builder::new(buf, mac);
    b.chassis_mac(mac).port_mac(mac).ttl(ttl);
    if ttl != 0 {
        b.port_description(b"Ethernet")
            .system_name(b"unit-2")
            .system_description(b"Example device, firmware 0.1.0, serial 0002")
            .station_only();
        if ip != [0; 4] {
            b.management_ipv4(ip, 1);
        } else {
            b.management_mac(mac, 1);
        }
        b.mac_phy(
            AutoNeg::Enabled,
            pmd::BASE_10T | pmd::BASE_10T_FULL | pmd::BASE_100TX | pmd::BASE_100TX_FULL,
            MauType::Base100TxFull,
        );
    }
    b.finish()
}

#[test]
fn builds_the_frame_an_end_station_sends() {
    let mut buf = [0u8; 400];
    let len = ours(&mut buf, [192, 168, 4, 53], DEFAULT_TTL_S).unwrap();
    let f = &buf[..len];
    assert_eq!((&f[..6], &f[12..14]), (&NEAREST_BRIDGE[..], &ETHERTYPE[..]));
    assert_eq!(
        &f[14..23],
        &[0x02, 7, 4, 0x00, 0x00, 0x5E, 0x00, 0x53, 0x02]
    ); // chassis ID first
    assert_eq!(
        &f[23..32],
        &[0x04, 7, 3, 0x00, 0x00, 0x5E, 0x00, 0x53, 0x02]
    ); // then port ID
    assert_eq!(&f[32..36], &[0x06, 2, 0, 121]); // then TTL
    assert_eq!(&f[len - 2..], &[0, 0]); // End TLV last
    let n = Neighbor::parse(f).unwrap();
    assert_eq!(s(n.chassis_id.as_bytes()), "00:00:5e:00:53:02");
    assert_eq!((n.ttl, n.management_ip), (121, Some([192, 168, 4, 53])));
    assert_eq!(s(n.system_name.as_bytes()), "unit-2");
    assert_eq!(
        s(n.system_description.as_bytes()),
        "Example device, firmware 0.1.0, serial 0002"
    );
    // byte for byte: MAC/PHY (negotiation supported+enabled, 10/100 half+full, 100BASE-TX full),
    // capabilities (station only), management address (IPv4, ifIndex 1, no OID)
    for tlv in [
        &[0xFE, 9, 0x00, 0x12, 0x0F, 1, 0x03, 0x6C, 0x00, 0x00, 0x10][..],
        &[0x0E, 4, 0x00, 0x80, 0x00, 0x80],
        &[0x10, 12, 5, 1, 192, 168, 4, 53, 2, 0, 0, 0, 1, 0],
    ] {
        assert!(f.windows(tlv.len()).any(|w| w == tlv), "{tlv:02x?}");
    }
    if let Ok(path) = std::env::var("LLDP_DUMP") {
        std::fs::write(path, f).unwrap();
    }
}

#[test]
fn builder_edge_cases() {
    let mut buf = [0u8; 400];
    // no address yet: the MAC address stands in as the management address
    let len = ours(&mut buf, [0; 4], 120).unwrap();
    assert_eq!(Neighbor::parse(&buf[..len]).unwrap().management_ip, None);
    let mac_tlv = [
        0x10, 14, 7, 6, 0x00, 0x00, 0x5E, 0x00, 0x53, 0x02, 2, 0, 0, 0, 1, 0,
    ];
    assert!(buf[..len].windows(mac_tlv.len()).any(|w| w == mac_tlv));
    // shutdown: the mandatory three and End, padded to the 60-byte minimum
    let len = ours(&mut buf, [0; 4], 0).unwrap();
    assert_eq!(len, MIN_FRAME_LEN);
    assert_eq!(&buf[32..38], &[0x06, 2, 0, 0, 0, 0]);
    // too small a buffer is reported, not overrun; so is a value too long for a TLV
    assert_eq!(ours(&mut [0u8; 40], [0; 4], 120), Err(Error::NoSpace));
    assert_eq!(
        Builder::new(&mut buf, [0; 6])
            .chassis_mac([0; 6])
            .port_mac([0; 6])
            .ttl(1)
            .tlv(9, &[&[0u8; 512]])
            .finish(),
        Err(Error::NoSpace)
    );
    // the mandatory TLVs must come first, in order
    assert_eq!(
        Builder::new(&mut buf, [0; 6])
            .port_mac([0; 6])
            .chassis_mac([0; 6])
            .ttl(1)
            .finish(),
        Err(Error::MissingMandatory)
    );
    assert_eq!(
        Builder::new(&mut buf, [0; 6])
            .chassis_mac([0; 6])
            .port_mac([0; 6])
            .finish(),
        Err(Error::MissingMandatory)
    );
    // a TLV allowed only once can't be added twice, and a shutdown frame can't hold optional TLVs
    assert_eq!(
        Builder::new(&mut buf, [0; 6])
            .chassis_mac([0; 6])
            .port_mac([0; 6])
            .ttl(9)
            .system_name(b"a")
            .system_name(b"b")
            .finish(),
        Err(Error::Duplicate(kind::SYSTEM_NAME))
    );
    assert_eq!(
        Builder::new(&mut buf, [0; 6])
            .chassis_mac([0; 6])
            .port_mac([0; 6])
            .ttl(9)
            .ttl(9)
            .finish(),
        Err(Error::Duplicate(kind::TTL))
    );
    assert_eq!(
        Builder::new(&mut buf, [0; 6])
            .chassis_mac([0; 6])
            .port_mac([0; 6])
            .ttl(9)
            .management_ipv4([10, 0, 0, 1], 1)
            .management_ipv4([10, 0, 0, 1], 2)
            .finish(),
        Err(Error::Duplicate(kind::MANAGEMENT_ADDRESS))
    );
    assert!(
        Builder::new(&mut buf, [0; 6])
            .chassis_mac([0; 6])
            .port_mac([0; 6])
            .ttl(9)
            .management_ipv4([10, 0, 0, 1], 1)
            .management_mac([2, 0, 0, 0, 0, 1], 1)
            .finish()
            .is_ok()
    );
    assert_eq!(
        Builder::new(&mut buf, [0; 6])
            .chassis_mac([0; 6])
            .port_mac([0; 6])
            .ttl(0)
            .system_name(b"a")
            .finish(),
        Err(Error::ShutdownNotEmpty)
    );
    // other helpers round-trip through the typed view
    let len = Builder::new_to(&mut buf, NEAREST_CUSTOMER_BRIDGE, [2, 0, 0, 0, 0, 9])
        .chassis_id(ChassisId::Local(b"box"))
        .port_id(PortId::InterfaceName(b"eth0"))
        .ttl(60)
        .port_vlan_id(VlanId::new(21).unwrap())
        .max_frame_size(1522)
        .capabilities([
            Supported::Enabled(Capability::Bridge),
            Supported::Disabled(Capability::Router),
        ])
        .finish()
        .unwrap();
    let f = Frame::new(&buf[..len]).unwrap();
    assert_eq!(f.destination(), NEAREST_CUSTOMER_BRIDGE);
    let n = Neighbor::from_frame(&f).unwrap();
    assert_eq!(
        (
            s(n.chassis_id.as_bytes()),
            s(n.port_id.as_bytes()),
            n.ttl,
            n.port_vlan,
            n.max_frame_size
        ),
        ("box", "eth0", 60, Some(21), Some(1522))
    );
}
