//! IEEE Std 802.1AB-2016, rule by rule: one test per requirement that applies to a frame parser
//! and builder, named after the clause that states it (`c8_5_2` is clause 8.5.2). `spec/README.md`
//! maps each clause to its test and says what could not be tested here.
//!
//! The IEEE 802.1 and IEEE 802.3 TLVs are defined elsewhere: in IEEE Std 802.1Q-2022 Annex D
//! (tests named `q_d2_1` for D.2.1) and IEEE Std 802.3-2022 Clause 79 (`e79_3_1` for 79.3.1),
//! the current editions of the documents the 2016 edition points to.
//!
//! Where the crate differs from the standard on purpose, the test checks what the crate does, and
//! `spec/README.md` gives the reason.
//!
//! Frames here are assembled byte by byte, not with `Builder`, so that a mistake made in both
//! the builder and the parser can't go unnoticed.
use lldp_wire::*;

const SRC: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];

/// Figure 8-2: a 7-bit type and a 9-bit length, then the information string.
fn tlv(kind: u8, value: &[u8]) -> Vec<u8> {
    assert!(kind <= 127 && value.len() <= 511);
    let mut v = (((kind as u16) << 9) | value.len() as u16)
        .to_be_bytes()
        .to_vec();
    v.extend_from_slice(value);
    v
}
/// Figure C.1: destination, source, the LLDP EtherType, then the LLDPDU.
fn eth(dst: [u8; 6], tlvs: &[Vec<u8>]) -> Vec<u8> {
    let mut f = [&dst[..], &SRC[..], &[0x88, 0xCC][..]].concat();
    for t in tlvs {
        f.extend_from_slice(t);
    }
    f
}
fn frame(tlvs: &[Vec<u8>]) -> Vec<u8> {
    eth([0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E], tlvs)
}
fn chassis() -> Vec<u8> {
    tlv(1, &[4, 0x00, 0x00, 0x5E, 0x00, 0x53, 0x01])
}
fn port() -> Vec<u8> {
    tlv(2, &[7, b'1'])
}
fn ttl(seconds: u16) -> Vec<u8> {
    tlv(3, &seconds.to_be_bytes())
}
fn end() -> Vec<u8> {
    tlv(0, &[])
}
fn org(oui: [u8; 3], subtype: u8, data: &[u8]) -> Vec<u8> {
    tlv(127, &[&oui[..], &[subtype], data].concat())
}
/// Figure 8-11: address string length, the address string (subtype and address), interface
/// numbering subtype, interface number, OID string length, OID.
fn mgmt(addr: &[u8], numbering: u8, number: u32, oid: &[u8]) -> Vec<u8> {
    tlv(
        8,
        &[
            &[addr.len() as u8][..],
            addr,
            &[numbering],
            &number.to_be_bytes(),
            &[oid.len() as u8],
            oid,
        ]
        .concat(),
    )
}
const DOT1: [u8; 3] = [0x00, 0x80, 0xC2];
const DOT3: [u8; 3] = [0x00, 0x12, 0x0F];
/// A well-formed LLDPDU: the three mandatory TLVs, `optional`, End Of LLDPDU.
fn lldpdu(optional: &[Vec<u8>]) -> Vec<u8> {
    frame(&[&[chassis(), port(), ttl(120)][..], optional, &[end()][..]].concat())
}
fn text(t: &[u8]) -> &str {
    std::str::from_utf8(t).unwrap()
}
/// The typed view of a frame's `i`th TLV.
fn nth(f: &[u8], i: usize) -> Result<Tlv<'_>, Error> {
    Frame::new(f)
        .unwrap()
        .tlvs()
        .nth(i)
        .unwrap()
        .unwrap()
        .decode()
}
fn org_of(oui: [u8; 3], subtype: u8, data: &[u8]) -> OrgTlv<'_> {
    Org { oui, subtype, data }.decode()
}
/// The frame `Builder` writes, given a closure that adds the TLVs.
fn built(add: impl FnOnce(&mut Builder)) -> Result<Vec<u8>, Error> {
    let mut buf = [0u8; 1700];
    let mut b = Builder::new(&mut buf, SRC);
    add(&mut b);
    let len = b.finish()?;
    Ok(buf[..len].to_vec())
}
fn mandatory(b: &mut Builder) {
    b.chassis_mac(SRC).port_id(PortId::Local(b"1")).ttl(120);
}

// ---- Clause 7: addressing ----

#[test]
fn c7_1_the_group_addresses_are_those_of_table_7_1() {
    assert_eq!(NEAREST_BRIDGE, [0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E]);
    assert_eq!(
        NEAREST_NON_TPMR_BRIDGE,
        [0x01, 0x80, 0xC2, 0x00, 0x00, 0x03]
    );
    assert_eq!(
        NEAREST_CUSTOMER_BRIDGE,
        [0x01, 0x80, 0xC2, 0x00, 0x00, 0x00]
    );
    // Table 7-2: the nearest bridge address is the one every system must support, and the
    // builder's default; the others, and any group or individual address, can be asked for
    assert_eq!(&built(mandatory).unwrap()[..6], &NEAREST_BRIDGE);
    for dst in [
        NEAREST_NON_TPMR_BRIDGE,
        NEAREST_CUSTOMER_BRIDGE,
        [0x02, 0, 0, 0, 0, 9],
    ] {
        let mut buf = [0u8; 64];
        let len = Builder::new_to(&mut buf, dst, SRC)
            .chassis_mac(SRC)
            .port_id(PortId::Local(b"1"))
            .ttl(120)
            .finish()
            .unwrap();
        assert_eq!(&buf[..6], &dst);
        // 7.4 a): an agent takes only frames sent to its own address, so the parser reports it
        assert_eq!(Frame::new(&buf[..len]).unwrap().destination(), dst);
    }
}

#[test]
fn c7_2_c7_3_built_frames_carry_the_source_address_and_the_lldp_ethertype() {
    assert_eq!(ETHERTYPE, [0x88, 0xCC]); // Table 7-3
    let f = built(mandatory).unwrap();
    assert_eq!(&f[6..12], &SRC); // 7.2: the sender's individual MAC address
    assert_eq!(&f[12..14], &[0x88, 0xCC]);
    assert_eq!(HEADER_LEN, 14); // Figure C.1: the LLDPDU starts here
    assert_eq!(&f[14..16], &[0x02, 0x07]);
    assert_eq!(Frame::new(&f).unwrap().source(), SRC);
}

#[test]
fn c7_4_b_other_ethertypes_are_not_lldp() {
    for ty in [[0x08, 0x00], [0x88, 0xCD], [0xCC, 0x88], [0x00, 0x00]] {
        let mut f = lldpdu(&[]);
        f[12..14].copy_from_slice(&ty);
        assert_eq!(Neighbor::parse(&f).err(), Some(Error::NotLldp), "{ty:02x?}");
    }
    // The SNAP encoding (AA-AA-03-00-00-00-88-CC) is for MACs without an EtherType field
    // (7.3, Figure C.2); on Ethernet it starts with an 802.3 length, which is not LLDP's type.
    let mut snap = [
        &NEAREST_BRIDGE[..],
        &SRC[..],
        &[0x00, 0x40, 0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0xCC][..],
    ]
    .concat();
    snap.extend_from_slice(&lldpdu(&[])[14..]);
    assert_eq!(Neighbor::parse(&snap).err(), Some(Error::NotLldp));
    for short in 0..14 {
        assert_eq!(
            Frame::new(&lldpdu(&[])[..short]).err(),
            Some(Error::NotLldp)
        );
    }
    // a header with nothing after it still counts as a frame, with no TLVs
    let whole = lldpdu(&[]);
    let bare = Frame::new(&whole[..14]).unwrap();
    assert_eq!(
        (bare.destination(), bare.source(), bare.tlvs().count()),
        (NEAREST_BRIDGE, SRC, 0)
    );
}

// ---- 8.1, 8.4: octet order and the TLV header ----

#[test]
fn c8_4_1_type_numbers_are_those_of_table_8_1() {
    assert_eq!(
        [
            kind::END,
            kind::CHASSIS_ID,
            kind::PORT_ID,
            kind::TTL,
            kind::PORT_DESCRIPTION,
            kind::SYSTEM_NAME,
            kind::SYSTEM_DESCRIPTION,
            kind::CAPABILITIES,
            kind::MANAGEMENT_ADDRESS,
            kind::ORG
        ],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 127]
    );
}

#[test]
fn c8_4_the_header_is_a_7_bit_type_then_a_9_bit_length() {
    // The type is the top seven bits of the first octet; that octet's low bit is the top bit
    // of the length.
    let long = [0xA5u8; 511];
    let f = frame(&[
        chassis(),
        port(),
        ttl(120),
        tlv(127, &long),
        tlv(9, &long[..256]),
        tlv(126, &long[..255]),
        end(),
    ]);
    let at = 14 + 9 + 4 + 4;
    assert_eq!(&f[at..at + 2], &[0xFF, 0xFF]); // type 127, length 511
    assert_eq!(&f[at + 513..at + 515], &[0x13, 0x00]); // type 9, length 256
    assert_eq!(&f[at + 771..at + 773], &[0xFC, 0xFF]); // type 126, length 255
    let p = Frame::new(&f).unwrap();
    let seen: Vec<(u8, usize)> = p
        .tlvs()
        .map(|t| {
            let t = t.unwrap();
            (t.kind, t.value.len())
        })
        .collect();
    assert_eq!(
        seen,
        [
            (1, 7),
            (2, 2),
            (3, 2),
            (127, 511),
            (9, 256),
            (126, 255),
            (0, 0)
        ]
    );
    assert_eq!(p.validate(), Ok(120));
    // and the builder writes the same headers
    let b = built(|b| {
        mandatory(b);
        b.tlv(127, &[&long])
            .tlv(9, &[&long[..256]])
            .tlv(126, &[&long[..255]]);
    })
    .unwrap();
    assert_eq!(&b[at..], &f[at..]);
}

#[test]
fn c8_4_a_value_over_511_octets_or_a_type_over_127_cannot_be_built() {
    assert!(
        built(|b| {
            mandatory(b);
            b.tlv(9, &[&[0u8; 511]]);
        })
        .is_ok()
    );
    assert_eq!(
        built(|b| {
            mandatory(b);
            b.tlv(9, &[&[0u8; 512]]);
        }),
        Err(Error::NoSpace)
    );
    assert_eq!(
        built(|b| {
            mandatory(b);
            b.tlv(9, &[&[0u8; 300], &[0u8; 212]]);
        }),
        Err(Error::NoSpace)
    ); // in pieces
    assert!(
        built(|b| {
            mandatory(b);
            b.tlv(127, &[&[0u8; 4]]);
        })
        .is_ok()
    );
    assert_eq!(
        built(|b| {
            mandatory(b);
            b.tlv(128, &[&[0u8; 4]]);
        }),
        Err(Error::NoSpace)
    );
}

#[test]
fn c8_1_multi_octet_numbers_are_most_significant_octet_first() {
    let f = lldpdu(&[
        tlv(7, &[0x01, 0x02, 0x01, 0x02]),
        mgmt(&[1, 10, 0, 0, 1], 2, 0x0102_0304, &[]),
        org(DOT1, 1, &[0x01, 0x02]),
        org(DOT3, 4, &[0x05, 0xEE]),
    ]);
    assert_eq!(
        Neighbor::parse(&frame(&[chassis(), port(), ttl(0x0102), end()]))
            .unwrap()
            .ttl,
        0x0102
    );
    assert_eq!(
        nth(&f, 3),
        Ok(Tlv::Capabilities {
            supported: 0x0102,
            enabled: 0x0102
        })
    );
    assert!(
        matches!(nth(&f, 4), Ok(Tlv::ManagementAddress(m)) if m.interface_number == 0x0102_0304)
    );
    let n = Neighbor::parse(&f).unwrap();
    assert_eq!(
        (n.port_vlan, n.max_frame_size),
        (Some(0x0102), Some(0x05EE))
    );
    let b = built(|b| {
        b.chassis_mac(SRC)
            .port_id(PortId::Local(b"1"))
            .ttl(0x0102)
            .tlv(7, &[&[0x01, 0x02, 0x01, 0x02]])
            .management_ipv4([10, 0, 0, 1], 0x0102_0304)
            .port_vlan_id(VlanId::new(0x0102).unwrap())
            .max_frame_size(0x05EE);
    })
    .unwrap();
    for want in [
        &[0x06, 2, 0x01, 0x02][..],
        &[0x0E, 4, 0x01, 0x02, 0x01, 0x02],
        &[2, 0x01, 0x02, 0x03, 0x04, 0],
        &[0x00, 0x80, 0xC2, 1, 0x01, 0x02],
        &[0x00, 0x12, 0x0F, 4, 0x05, 0xEE],
    ] {
        assert!(b.windows(want.len()).any(|w| w == want), "{want:02x?}");
    }
}

// ---- 8.2: the LLDPDU ----

#[test]
fn c8_2_a_the_three_mandatory_tlvs_come_first_and_in_order() {
    let (c, p, t) = (chassis(), port(), ttl(120));
    assert_eq!(
        Frame::new(&frame(&[c.clone(), p.clone(), t.clone(), end()]))
            .unwrap()
            .validate(),
        Ok(120)
    );
    for wrong in [
        [&c, &t, &p],
        [&p, &c, &t],
        [&p, &t, &c],
        [&t, &c, &p],
        [&t, &p, &c],
    ] {
        let f = frame(&[wrong[0].clone(), wrong[1].clone(), wrong[2].clone(), end()]);
        assert_eq!(Neighbor::parse(&f).err(), Some(Error::MissingMandatory));
    }
    // an optional TLV ahead of them, or one of them missing
    let name = tlv(5, b"sw");
    assert_eq!(
        Neighbor::parse(&frame(&[
            name.clone(),
            c.clone(),
            p.clone(),
            t.clone(),
            end()
        ]))
        .err(),
        Some(Error::MissingMandatory)
    );
    assert_eq!(
        Neighbor::parse(&frame(&[
            c.clone(),
            name.clone(),
            p.clone(),
            t.clone(),
            end()
        ]))
        .err(),
        Some(Error::MissingMandatory)
    );
    assert_eq!(
        Neighbor::parse(&frame(&[c.clone(), p.clone(), name, t.clone(), end()])).err(),
        Some(Error::MissingMandatory)
    );
    for missing in [
        vec![p.clone(), t.clone()],
        vec![c.clone(), t.clone()],
        vec![c.clone(), p.clone()],
        vec![c.clone()],
        vec![],
    ] {
        assert_eq!(
            Neighbor::parse(&frame(&[&missing[..], &[end()][..]].concat())).err(),
            Some(Error::MissingMandatory)
        );
    }
    // and the builder refuses to finish a frame that breaks the rule
    assert_eq!(
        built(|b| {
            b.port_id(PortId::Local(b"1")).chassis_mac(SRC).ttl(120);
        }),
        Err(Error::MissingMandatory)
    );
    assert_eq!(
        built(|b| {
            b.chassis_mac(SRC).ttl(120).port_id(PortId::Local(b"1"));
        }),
        Err(Error::MissingMandatory)
    );
    assert_eq!(
        built(|b| {
            b.system_name(b"sw")
                .chassis_mac(SRC)
                .port_id(PortId::Local(b"1"))
                .ttl(120);
        }),
        Err(Error::MissingMandatory)
    );
    assert_eq!(
        built(|b| {
            b.chassis_mac(SRC).port_id(PortId::Local(b"1"));
        }),
        Err(Error::MissingMandatory)
    );
    assert_eq!(built(|_| {}), Err(Error::MissingMandatory));
}

#[test]
fn c8_2_b_optional_tlvs_may_come_in_any_order() {
    let opt = [
        tlv(4, b"port 1"),
        tlv(5, b"sw"),
        tlv(6, b"a switch"),
        mgmt(&[1, 10, 0, 0, 1], 2, 1, &[]),
        org(DOT1, 1, &[0, 21]),
        org(DOT3, 4, &[0x05, 0xEE]),
        org(DOT3, 2, &[0x07, 1, 0]),
        tlv(7, &[0, 4, 0, 4]),
    ];
    let want = Neighbor::parse(&lldpdu(&opt)).unwrap();
    assert_eq!(
        (
            text(want.system_name.as_bytes()),
            want.management_ip,
            want.port_vlan,
            want.max_frame_size,
            want.power_sourcing
        ),
        ("sw", Some([10, 0, 0, 1]), Some(21), Some(1518), true)
    );
    let mut o = opt.to_vec();
    for _ in 0..opt.len() {
        o.rotate_left(1);
        assert_eq!(Neighbor::parse(&lldpdu(&o)).unwrap(), want);
        let mut r = o.clone();
        r.reverse();
        assert_eq!(Neighbor::parse(&lldpdu(&r)).unwrap(), want);
    }
}

#[test]
fn c8_2_b_a_vlan_name_ahead_of_the_port_vlan_id_is_still_matched_to_it() {
    let (pvid, name) = (
        org(DOT1, 1, &[0, 21]),
        org(
            DOT1,
            3,
            &[0, 21, 7, b'c', b'o', b'n', b't', b'r', b'o', b'l'],
        ),
    );
    let a = Neighbor::parse(&lldpdu(&[pvid.clone(), name.clone()])).unwrap();
    assert_eq!(
        (a.port_vlan, text(a.port_vlan_name.as_bytes())),
        (Some(21), "control")
    );
    assert_eq!(Neighbor::parse(&lldpdu(&[name, pvid])).unwrap(), a);
}

#[test]
fn c8_2_an_lldpdu_may_end_without_an_end_of_lldpdu_tlv() {
    // "An End of LLDPDU TLV may be present"; 9.2.7.7.1 h): reaching the end of the LLDPDU
    // passes up what was validated
    let f = frame(&[chassis(), port(), ttl(120), tlv(5, b"sw")]);
    assert_eq!(
        text(Neighbor::parse(&f).unwrap().system_name.as_bytes()),
        "sw"
    );
    assert_eq!(
        Neighbor::parse(&frame(&[chassis(), port(), ttl(120)]))
            .unwrap()
            .ttl,
        120
    );
    assert_eq!(
        Neighbor::parse(&f),
        Neighbor::parse(&lldpdu(&[tlv(5, b"sw")]))
    );
}

#[test]
fn c8_2_c_an_end_of_lldpdu_tlv_is_the_last_tlv() {
    for add in [
        (|b| {
            mandatory(b);
        }) as fn(&mut Builder),
        |b| {
            mandatory(b);
            b.system_name(b"a name long enough that the frame needs no padding at all, none");
        },
    ] {
        let f = built(add).unwrap();
        let p = Frame::new(&f).unwrap();
        let last = p.tlvs().last().unwrap().unwrap();
        assert_eq!((last.kind, last.value.len()), (0, 0));
        let used: usize = 14 + p.tlvs().map(|t| 2 + t.unwrap().value.len()).sum::<usize>();
        assert_eq!(&f[used - 2..used], &[0, 0]); // 8.5.1: two octets, all zero
        assert!(f[used..].iter().all(|&b| b == 0) && f.len() >= MIN_FRAME_LEN); // then only padding
        assert_eq!(p.tlvs().filter(|t| t.unwrap().kind == 0).count(), 1);
    }
    // on receipt, nothing after it is a TLV
    let f = frame(&[chassis(), port(), ttl(120), end(), tlv(5, b"sw")]);
    assert_eq!(Frame::new(&f).unwrap().tlvs().count(), 4);
    assert!(Neighbor::parse(&f).unwrap().system_name.is_empty());
}

#[test]
fn c8_2_an_lldpdu_of_1500_octets_can_be_built() {
    // 9 + 4 + 4 for the mandatory three, 2 for End, and 1481 octets of optional TLVs
    let f = built(|b| {
        mandatory(b);
        b.tlv(9, &[&[0u8; 511]])
            .tlv(9, &[&[0u8; 511]])
            .tlv(9, &[&[0u8; 453]]);
    })
    .unwrap();
    assert_eq!(f.len() - 14, 1500);
    assert_eq!(Frame::new(&f).unwrap().validate(), Ok(120));
}

#[test]
fn c8_2_an_lldpdu_over_1500_octets_is_not_built() {
    assert_eq!(
        built(|b| {
            mandatory(b);
            b.tlv(9, &[&[0u8; 511]])
                .tlv(9, &[&[0u8; 511]])
                .tlv(9, &[&[0u8; 454]]);
        }),
        Err(Error::NoSpace)
    );
    assert_eq!(
        built(|b| {
            mandatory(b);
            b.tlv(9, &[&[0u8; 511]])
                .tlv(9, &[&[0u8; 511]])
                .tlv(9, &[&[0u8; 511]]);
        }),
        Err(Error::NoSpace)
    );
}

#[test]
fn c8_5_tlvs_an_lldpdu_may_hold_only_once_are_not_built_twice() {
    assert!(
        built(|b| {
            mandatory(b);
            b.chassis_mac(SRC);
        })
        .is_err()
    );
    assert!(
        built(|b| {
            mandatory(b);
            b.port_id(PortId::Local(b"2"));
        })
        .is_err()
    );
    assert!(
        built(|b| {
            mandatory(b);
            b.ttl(60);
        })
        .is_err()
    );
    assert!(
        built(|b| {
            mandatory(b);
            b.system_name(b"a").system_name(b"b");
        })
        .is_err()
    );
    assert!(
        built(|b| {
            mandatory(b);
            b.system_description(b"a").system_description(b"b");
        })
        .is_err()
    );
    assert!(
        built(|b| {
            mandatory(b);
            b.station_only().station_only();
        })
        .is_err()
    );
    assert!(
        built(|b| {
            mandatory(b);
            b.management_ipv4([10, 0, 0, 1], 1)
                .management_ipv4([10, 0, 0, 1], 2);
        })
        .is_err()
    );
    // 8.5.9.9 b): different management addresses are allowed
    assert!(
        built(|b| {
            mandatory(b);
            b.management_ipv4([10, 0, 0, 1], 1)
                .management_ipv4([10, 0, 0, 2], 1);
        })
        .is_ok()
    );
    // the same address may not be sent twice, even if the interface fields after it differ
    let management =
        |numbering: u8| [&[5u8, 1, 10, 0, 0, 1][..], &[numbering, 0, 0, 0, 1, 0]].concat();
    assert_eq!(
        built(|b| {
            mandatory(b);
            b.tlv(8, &[&management(2)]).tlv(8, &[&management(3)]);
        })
        .err(),
        Some(Error::Duplicate(8))
    );
    assert!(
        built(|b| {
            mandatory(b);
            b.tlv(8, &[&management(2)]);
        })
        .is_ok()
    );
}

#[test]
fn a_frame_is_built_in_room_that_is_exactly_its_length_and_in_none_that_is_shorter() {
    let add = |b: &mut Builder| {
        mandatory(b);
        b.system_name(
            b"a name long enough to take the frame past the sixty octets of the shortest",
        );
    };
    let frame = built(add).unwrap();
    assert!(frame.len() > 60);
    let mut exact = vec![0u8; frame.len()];
    let mut b = Builder::new(&mut exact, SRC);
    add(&mut b);
    assert_eq!(b.finish(), Ok(frame.len()));
    assert_eq!(exact, frame);
    let mut short = vec![0u8; frame.len() - 1];
    let mut b = Builder::new(&mut short, SRC);
    add(&mut b);
    assert_eq!(b.finish(), Err(Error::NoSpace));
}

// ---- 8.5.1 and 9.2.7.7.2 f): End Of LLDPDU ----

#[test]
fn c9_2_7_7_2_f_anything_after_the_end_tlv_is_ignored() {
    let want = Neighbor::parse(&lldpdu(&[tlv(5, b"sw")])).unwrap();
    // pad octets are unspecified (8.5.1 note): TLV-shaped ones, a second set of mandatory
    // TLVs, and a header that runs off the end of the frame
    for pad in [
        vec![0u8; 40],
        tlv(5, b"other"),
        [chassis(), port(), ttl(1)].concat(),
        vec![0xFE, 0xFF, 1, 2, 3],
        vec![0x0A],
    ] {
        let mut f = lldpdu(&[tlv(5, b"sw")]);
        f.extend_from_slice(&pad);
        assert_eq!(Neighbor::parse(&f), Ok(want), "{pad:02x?}");
        assert_eq!(Frame::new(&f).unwrap().tlvs().count(), 5);
    }
}

// ---- 8.5.2, 8.5.3 and 9.2.7.7.1 a), b): Chassis ID and Port ID ----

#[test]
fn c9_2_7_7_1_a_b_chassis_and_port_id_strings_are_2_to_256_octets() {
    let id = |kind: u8, len: usize| {
        let mut v = vec![7u8];
        v.extend(std::iter::repeat_n(b'x', len - 1));
        tlv(kind, &v)
    };
    for len in [2usize, 3, 255, 256] {
        assert_eq!(
            Frame::new(&frame(&[id(1, len), port(), ttl(120), end()]))
                .unwrap()
                .validate(),
            Ok(120),
            "chassis {len}"
        );
        assert_eq!(
            Frame::new(&frame(&[chassis(), id(2, len), ttl(120), end()]))
                .unwrap()
                .validate(),
            Ok(120),
            "port {len}"
        );
    }
    for len in [257usize, 300, 511] {
        assert_eq!(
            Neighbor::parse(&frame(&[id(1, len), port(), ttl(120), end()])).err(),
            Some(Error::MissingMandatory),
            "chassis {len}"
        );
        assert_eq!(
            Neighbor::parse(&frame(&[chassis(), id(2, len), ttl(120), end()])).err(),
            Some(Error::MissingMandatory),
            "port {len}"
        );
    }
    // a subtype with no ID after it (8.5.2.3, 8.5.3.3: the ID is non-null), and nothing at all
    for short in [&[7u8][..], &[]] {
        assert_eq!(
            Neighbor::parse(&frame(&[tlv(1, short), port(), ttl(120), end()])).err(),
            Some(Error::MissingMandatory)
        );
        assert_eq!(
            Neighbor::parse(&frame(&[chassis(), tlv(2, short), ttl(120), end()])).err(),
            Some(Error::MissingMandatory)
        );
        assert!(
            RawTlv {
                kind: 1,
                value: short
            }
            .decode()
            .is_err()
                && RawTlv {
                    kind: 2,
                    value: short
                }
                .decode()
                .is_err()
        );
    }
    assert!(
        RawTlv {
            kind: 1,
            value: &[7; 257]
        }
        .decode()
        .is_err()
            && RawTlv {
                kind: 2,
                value: &[7; 257]
            }
            .decode()
            .is_err()
    );
}

#[test]
fn c8_5_2_c8_5_3_the_builder_writes_ids_of_1_to_255_octets() {
    let f = built(|b| {
        b.chassis_id(ChassisId::Local(b"box"))
            .port_id(PortId::InterfaceName(b"eth0"))
            .ttl(120);
    })
    .unwrap();
    assert_eq!(
        &f[14..28],
        &[
            0x02, 4, 7, b'b', b'o', b'x', 0x04, 5, 5, b'e', b't', b'h', b'0', 0x06
        ]
    ); // Figures 8-4, 8-5
    assert_eq!(
        built(|b| {
            b.chassis_id(ChassisId::Local(b""))
                .port_id(PortId::Local(b"1"))
                .ttl(120);
        }),
        Err(Error::MissingMandatory)
    );
    assert_eq!(
        built(|b| {
            b.chassis_mac(SRC).port_id(PortId::Local(b"")).ttl(120);
        }),
        Err(Error::MissingMandatory)
    );
    // longer input is cut to the 255 the TLV can hold
    let f = built(|b| {
        b.chassis_id(ChassisId::Local(&[b'c'; 300]))
            .port_id(PortId::Local(&[b'p'; 300]))
            .ttl(120);
    })
    .unwrap();
    let lens: Vec<usize> = Frame::new(&f)
        .unwrap()
        .tlvs()
        .take(2)
        .map(|t| t.unwrap().value.len())
        .collect();
    assert_eq!(lens, [256, 256]);
    assert_eq!(Frame::new(&f).unwrap().validate(), Ok(120));
    // the MAC address helpers use the subtypes of Table 8-2 (4) and Table 8-3 (3)
    let f = built(|b| {
        b.chassis_mac(SRC).port_mac(SRC).ttl(120);
    })
    .unwrap();
    assert_eq!(
        (&f[14..17], &f[23..26]),
        (&[0x02, 7, 4][..], &[0x04, 7, 3][..])
    );
}

#[test]
fn c8_5_2_2_c8_5_3_2_id_subtypes_are_numbered_differently_for_chassis_and_port() {
    let mac = [0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03];
    let ids = |cs: u8, cv: &[u8], ps: u8, pv: &[u8]| {
        let n = Neighbor::parse(&frame(&[
            tlv(1, &[&[cs][..], cv].concat()),
            tlv(2, &[&[ps][..], pv].concat()),
            ttl(120),
            end(),
        ]))
        .unwrap();
        (
            text(n.chassis_id.as_bytes()).to_string(),
            text(n.port_id.as_bytes()).to_string(),
        )
    };
    // MAC address: chassis subtype 4, port subtype 3
    assert_eq!(
        ids(4, &mac, 3, &mac),
        ("aa:bb:cc:01:02:03".into(), "aa:bb:cc:01:02:03".into())
    );
    // network address: chassis subtype 5, port subtype 4; the footnote's own example
    // (IANA address family 1, then C0-00-02-0A = 192.0.2.10)
    let ip = [1, 0xC0, 0x00, 0x02, 0x0A];
    assert_eq!(
        ids(5, &ip, 4, &ip),
        ("192.0.2.10".into(), "192.0.2.10".into())
    );
    // interface name (chassis 6, port 5) and locally assigned (7) are text
    assert_eq!(ids(6, b"eth0", 5, b"eth0"), ("eth0".into(), "eth0".into()));
    assert_eq!(
        ids(7, b"rack 3", 7, b"0/34"),
        ("rack 3".into(), "0/34".into())
    );
    // the typed view keeps the subtype and the ID apart
    let f = frame(&[
        tlv(1, &[&[4][..], &mac[..]].concat()),
        tlv(2, &[5, b'e', b'0']),
        ttl(120),
        end(),
    ]);
    assert_eq!(nth(&f, 0), Ok(Tlv::ChassisId(ChassisId::Mac(mac))));
    assert_eq!(nth(&f, 1), Ok(Tlv::PortId(PortId::InterfaceName(b"e0"))));
}

#[test]
fn c9_2_7_7_2_a_a_second_chassis_id_port_id_or_ttl_discards_the_lldpdu() {
    for dup in [
        chassis(),
        tlv(1, &[7, b'x']),
        port(),
        tlv(2, &[7, b'2']),
        ttl(120),
        ttl(60),
    ] {
        let f = lldpdu(&[tlv(5, b"sw"), dup.clone()]);
        assert!(Neighbor::parse(&f).is_err(), "{dup:02x?}");
        assert!(Frame::new(&f).unwrap().validate().is_err(), "{dup:02x?}");
    }
}

#[test]
fn c9_2_7_7_1_the_msap_identifier_is_the_whole_chassis_id_and_port_id() {
    let id = |kind: u8, last: u8| {
        let mut v = vec![7u8];
        v.extend_from_slice(&[b'x'; 59]);
        v.push(last);
        tlv(kind, &v)
    };
    let a = Neighbor::parse(&frame(&[id(1, b'a'), id(2, b'a'), ttl(120), end()])).unwrap();
    let other_chassis =
        Neighbor::parse(&frame(&[id(1, b'b'), id(2, b'a'), ttl(120), end()])).unwrap();
    let other_port = Neighbor::parse(&frame(&[id(1, b'a'), id(2, b'b'), ttl(120), end()])).unwrap();
    assert!(a.same_port(&a));
    assert!(!a.same_port(&other_chassis) && !a.same_port(&other_port));
}

#[test]
fn c8_5_2_c8_5_3_every_id_a_frame_can_hold_is_read_and_written_back_the_same() {
    // every subtype, with IDs around the lengths of a MAC address and of a network address after
    // its family number
    for subtype in 0..=255u8 {
        for len in [1usize, 3, 5, 6, 7, 16, 17, 18, 255] {
            for family in [0u8, 1, 2, 6, 255] {
                let value: Vec<u8> = [family].into_iter().chain(1..=255).take(len).collect();
                let id = [&[subtype][..], &value].concat();
                let f = frame(&[tlv(1, &id), tlv(2, &id), ttl(120), end()]);
                let (Ok(Tlv::ChassisId(c)), Ok(Tlv::PortId(p))) = (nth(&f, 0), nth(&f, 1)) else {
                    panic!("{id:02x?}");
                };
                assert_eq!(
                    (c.subtype().number(), p.subtype().number()),
                    (subtype, subtype)
                );
                let g = built(|b| {
                    b.chassis_id(c).port_id(p).ttl(120);
                })
                .unwrap();
                assert_eq!(g[14..f.len()], f[14..], "{id:02x?}");
            }
        }
    }
}

#[test]
fn c8_5_2_2_an_address_of_the_wrong_length_is_not_an_address() {
    let id = |subtype: u8, value: &[u8]| {
        let v = [&[subtype][..], value].concat();
        let f = frame(&[tlv(1, &v), port(), ttl(120), end()]);
        let Ok(Tlv::ChassisId(id)) = nth(&f, 0) else {
            panic!("{v:02x?}");
        };
        format!("{id:?}")
    };
    assert_eq!(id(4, &[1, 2, 3, 4, 5, 6]), "Mac([1, 2, 3, 4, 5, 6])");
    assert_eq!(id(5, &[1, 192, 0, 2, 1]), "Ipv4([192, 0, 2, 1])");
    assert!(id(5, &[&[2][..], &[0; 16]].concat()).starts_with("Ipv6("));
    for (subtype, name) in [
        (1, "Component("),
        (2, "InterfaceAlias("),
        (3, "PortComponent("),
        (6, "InterfaceName("),
        (7, "Local("),
    ] {
        assert!(id(subtype, b"x").starts_with(name), "{name}");
    }
    let port_names = [
        "InterfaceAlias(",
        "PortComponent(",
        "Other {",
        "Other {",
        "InterfaceName(",
        "AgentCircuitId(",
        "Local(",
    ];
    for (subtype, name) in (1..).zip(port_names) {
        let id = PortId::new(PortIdSubtype::from_number(subtype), b"x");
        assert!(format!("{id:?}").starts_with(name), "{name}");
    }
    for (subtype, value) in [
        (4u8, &[1u8, 2, 3][..]),
        (4, &[1, 2, 3, 4, 5, 6, 7]),
        (5, &[1, 192, 0, 2]),
        (5, &[2, 0]),
        (5, &[6, 1, 2, 3, 4, 5, 6]),
        (0, b"x"),
    ] {
        assert!(id(subtype, value).starts_with("Other {"), "{value:02x?}");
    }
}

// ---- 8.5.4, 9.2.5 and 9.2.7.7.1 c): Time To Live ----

#[test]
fn c9_2_7_7_1_c_the_ttl_is_the_first_two_octets_of_a_string_of_two_or_more() {
    for short in [&[][..], &[120]] {
        assert_eq!(
            Neighbor::parse(&frame(&[chassis(), port(), tlv(3, short), end()])).err(),
            Some(Error::MissingMandatory)
        );
        assert!(
            RawTlv {
                kind: 3,
                value: short
            }
            .decode()
            .is_err()
        );
    }
    assert_eq!(
        Neighbor::parse(&frame(&[chassis(), port(), tlv(3, &[0, 120]), end()]))
            .unwrap()
            .ttl,
        120
    );
    assert_eq!(
        Neighbor::parse(&frame(&[
            chassis(),
            port(),
            tlv(3, &[1, 0, 0xFF, 0xFF]),
            end()
        ]))
        .unwrap()
        .ttl,
        256
    );
    assert_eq!(
        RawTlv {
            kind: 3,
            value: &[1, 0, 0xFF]
        }
        .decode(),
        Ok(Tlv::Ttl(256))
    );
}

#[test]
fn c8_5_4_1_the_ttl_is_any_value_from_0_to_65535() {
    for s in [0u16, 1, 120, 121, 65535] {
        let f = built(|b| {
            b.chassis_mac(SRC).port_id(PortId::Local(b"1")).ttl(s);
        })
        .unwrap();
        assert_eq!(&f[27..31], &[0x06, 2, (s >> 8) as u8, s as u8]); // Figure 8-6: type 3, length 2
        assert_eq!(Neighbor::parse(&f).unwrap().ttl, s);
    }
}

#[test]
fn c9_2_5_7_the_default_transmit_interval_is_30_s() {
    assert_eq!(DEFAULT_TX_INTERVAL_S, 30); // msgTxInterval
}

#[test]
fn c9_2_5_22_the_default_ttl_is_four_transmit_intervals_plus_one_second() {
    assert_eq!(DEFAULT_TTL_S as u32, DEFAULT_TX_INTERVAL_S * 4 + 1);
}

#[test]
fn c9_2_7_7_1_c_a_shutdown_lldpdu_is_reported_with_a_ttl_of_zero() {
    let n = Neighbor::parse(&frame(&[chassis(), port(), ttl(0), end()])).unwrap();
    assert_eq!(
        (
            n.ttl,
            text(n.chassis_id.as_bytes()),
            text(n.port_id.as_bytes())
        ),
        (0, "00:00:5e:00:53:01", "1")
    );
    assert_eq!(
        Neighbor::parse(&frame(&[chassis(), port(), ttl(0)]))
            .unwrap()
            .ttl,
        0
    ); // 9.2.7.3 c): End is optional
    // the MSAP identifier is the same as in the normal LLDPDU it cancels
    assert!(n.same_port(&Neighbor::parse(&lldpdu(&[tlv(5, b"sw")])).unwrap()));
}

#[test]
fn c9_2_7_7_1_c_validation_stops_at_a_ttl_of_zero() {
    for rest in [vec![0xFE, 0xFF, 1, 2, 3], vec![0x0A], tlv(7, &[0, 1])] {
        let mut f = frame(&[chassis(), port(), ttl(0)]);
        f.extend_from_slice(&rest);
        assert_eq!(Neighbor::parse(&f).map(|n| n.ttl), Ok(0), "{rest:02x?}");
    }
}

#[test]
fn c9_2_7_3_a_shutdown_lldpdu_is_the_mandatory_tlvs_with_a_ttl_of_zero() {
    let f = built(|b| {
        b.chassis_mac(SRC).port_mac(SRC).ttl(0);
    })
    .unwrap();
    let kinds: Vec<u8> = Frame::new(&f)
        .unwrap()
        .tlvs()
        .map(|t| t.unwrap().kind)
        .collect();
    assert_eq!(kinds, [1, 2, 3, 0]);
    assert_eq!(&f[32..38], &[0x06, 2, 0, 0, 0, 0]); // TTL 0, then End
    assert_eq!(f.len(), MIN_FRAME_LEN);
}

#[test]
fn c9_2_7_3_the_shutdown_frame_cancels_the_device_that_announced_itself() {
    let (chassis, port) = (ChassisId::Local(b"box"), PortId::InterfaceName(b"eth0"));
    let announced = built(|b| {
        b.chassis_id(chassis)
            .port_id(port)
            .ttl(120)
            .system_name(b"sw");
    })
    .unwrap();
    let mut buf = [0xAA; 60];
    let len = Builder::shutdown(&mut buf, SRC, chassis, port).unwrap();
    let (was, now) = (
        Neighbor::parse(&announced).unwrap(),
        Neighbor::parse(&buf[..len]).unwrap(),
    );
    assert!(now.same_port(&was) && now.ttl == 0);
    assert_eq!(buf[..6], NEAREST_BRIDGE);
    Builder::shutdown_to(&mut buf, NEAREST_CUSTOMER_BRIDGE, SRC, chassis, port).unwrap();
    assert_eq!(buf[..6], NEAREST_CUSTOMER_BRIDGE);
    assert_eq!(
        Builder::shutdown(&mut buf[..59], SRC, chassis, port),
        Err(Error::NoSpace)
    );
}

#[test]
fn c9_2_7_3_a_shutdown_lldpdu_with_optional_tlvs_is_not_built() {
    assert!(
        built(|b| {
            b.chassis_mac(SRC).port_mac(SRC).ttl(0).system_name(b"sw");
        })
        .is_err()
    );
    assert!(
        built(|b| {
            b.chassis_mac(SRC)
                .port_mac(SRC)
                .ttl(0)
                .port_vlan_id(VlanId::new(21).unwrap());
        })
        .is_err()
    );
}

// ---- 8.5.5 to 8.5.7: Port Description, System Name, System Description ----

#[test]
fn c8_5_5_to_8_5_7_the_builder_writes_text_tlvs_of_0_to_255_octets() {
    let long = [b'n'; 300];
    let f = built(|b| {
        mandatory(b);
        b.port_description(b"")
            .system_name(&long[..255])
            .system_description(&long);
    })
    .unwrap();
    let p = Frame::new(&f).unwrap();
    let seen: Vec<(u8, usize)> = p
        .tlvs()
        .skip(3)
        .take(3)
        .map(|t| {
            let t = t.unwrap();
            (t.kind, t.value.len())
        })
        .collect();
    assert_eq!(seen, [(4, 0), (5, 255), (6, 255)]); // an empty one is allowed; 300 is cut to 255
    assert_eq!(nth(&f, 3), Ok(Tlv::PortDescription(b"")));
    assert_eq!(nth(&f, 4), Ok(Tlv::SystemName(&long[..255])));
    assert_eq!(nth(&f, 5), Ok(Tlv::SystemDescription(&long[..255])));
    assert_eq!(&f[31..33], &[0x08, 0]); // Figure 8-7: type 4
    // 8.4.3 c) 3): text is UTF-8 and is handed over untouched
    let f = lldpdu(&[tlv(5, "Bühne-1".as_bytes())]);
    assert_eq!(nth(&f, 3), Ok(Tlv::SystemName("Bühne-1".as_bytes())));
    assert_eq!(
        text(Neighbor::parse(&f).unwrap().system_name.as_bytes()),
        "Bühne-1"
    );
}

#[test]
fn c9_2_7_7_2_note_a_repeated_optional_tlv_does_not_discard_the_lldpdu() {
    // the receiver records one of the values, unspecified which
    let n = Neighbor::parse(&lldpdu(&[
        tlv(5, b"first"),
        tlv(4, b"p1"),
        tlv(5, b"second"),
        tlv(4, b"p2"),
        tlv(6, b"d1"),
        tlv(6, b"d2"),
    ]))
    .unwrap();
    assert!(["first", "second"].contains(&text(n.system_name.as_bytes())));
    assert!(["p1", "p2"].contains(&text(n.port_description.as_bytes())));
    assert!(["d1", "d2"].contains(&text(n.system_description.as_bytes())));
}

// ---- 8.5.8: System Capabilities ----

#[test]
fn c8_5_8_1_capability_bits_are_those_of_table_8_4() {
    // the table numbers bits from 1, the least significant
    let bits = [
        capability::OTHER,
        capability::REPEATER,
        capability::BRIDGE,
        capability::WLAN_AP,
        capability::ROUTER,
        capability::TELEPHONE,
        capability::DOCSIS,
        capability::STATION_ONLY,
    ];
    for (i, b) in bits.iter().enumerate() {
        assert_eq!(*b, 1 << i);
    }
    // Figure 8-10: system capabilities, then enabled capabilities, two octets each
    let f = built(|b| {
        mandatory(b);
        b.capabilities([
            Supported::Enabled(Capability::Bridge),
            Supported::Disabled(Capability::Router),
        ]);
    })
    .unwrap();
    assert_eq!(&f[31..37], &[0x0E, 4, 0x00, 0x14, 0x00, 0x04]);
    assert_eq!(
        nth(&f, 3),
        Ok(Tlv::Capabilities {
            supported: 0x0014,
            enabled: 0x0004
        })
    );
    // the footnote: Station Only is not set together with any other bit
    let f = built(|b| {
        mandatory(b);
        b.station_only();
    })
    .unwrap();
    assert_eq!(&f[31..37], &[0x0E, 4, 0x00, 0x80, 0x00, 0x80]);
    // bits 9 to 11: C-VLAN, S-VLAN and Two-port MAC Relay components
    assert_eq!(
        RawTlv {
            kind: 7,
            value: &[0x07, 0x14, 0x01, 0x04]
        }
        .decode(),
        Ok(Tlv::Capabilities {
            supported: 0x0714,
            enabled: 0x0104
        })
    );
}

#[test]
fn c8_5_8_3_an_enabled_capability_that_is_not_a_system_capability_is_an_error() {
    for (supported, enabled) in [(0x0004u16, 0x0010u16), (0x0000, 0x0080), (0x0014, 0x001C)] {
        let v = [supported.to_be_bytes(), enabled.to_be_bytes()].concat();
        assert!(
            !matches!(
                RawTlv { kind: 7, value: &v }.decode(),
                Ok(Tlv::Capabilities { .. })
            ),
            "{supported:04x} {enabled:04x}"
        );
    }
}

#[test]
fn c8_5_8_3_the_builder_enables_only_capabilities_the_system_has() {
    use Capability::*;
    let all = [
        Other, Repeater, Bridge, WlanAp, Router, Telephone, Docsis, CVlan, SVlan, Tpmr,
    ];
    // Table 8-4, but for bit 0x80: Station Only
    assert_eq!(
        all.map(Capability::bit),
        [1, 2, 4, 8, 0x10, 0x20, 0x40, 0x100, 0x200, 0x400]
    );
    let states = |c| [Supported::Enabled(c), Supported::Disabled(c)];
    // every list of two, the same capability twice and in both states included
    for a in all.into_iter().flat_map(states) {
        for b in all.into_iter().flat_map(states) {
            let f = built(|f| {
                mandatory(f);
                f.capabilities([a, b]);
            })
            .unwrap();
            let Ok(Tlv::Capabilities { supported, enabled }) = nth(&f, 3) else {
                panic!("{a:?} {b:?}");
            };
            let bit = |s| match s {
                Supported::Enabled(c) => (c.bit(), c.bit()),
                Supported::Disabled(c) => (c.bit(), 0),
            };
            assert_eq!(supported, bit(a).0 | bit(b).0);
            assert_eq!(enabled, bit(a).1 | bit(b).1);
        }
    }
}

#[test]
fn c9_2_7_7_2_the_builder_refuses_a_tlv_that_receivers_discard() {
    let long = [b'n'; 300];
    let cases: [(u8, &[u8], Error); 7] = [
        (7, &[0x00, 0x04, 0x00, 0x14], Error::InvalidTlv(7)), // router enabled, not supported
        (4, &long, Error::InvalidTlv(4)),
        (5, &long, Error::InvalidTlv(5)),
        (6, &long, Error::InvalidTlv(6)),
        // a management address with an octet left over
        (
            8,
            &[5, 1, 192, 0, 2, 53, 2, 0, 0, 0, 1, 0, 9],
            Error::BadLength(8),
        ),
        // a protocol VLAN that is enabled, but not supported
        (
            127,
            &[0x00, 0x80, 0xC2, 2, 0x04, 0, 5],
            Error::InvalidTlv(127),
        ),
        // a protocol VLAN over 4094
        (
            127,
            &[0x00, 0x80, 0xC2, 2, 0x06, 0x0F, 0xFF],
            Error::InvalidTlv(127),
        ),
    ];
    for (kind, value, error) in cases {
        let mut buf = [0; 600];
        let mut b = Builder::new(&mut buf, SRC);
        mandatory(&mut b);
        assert_eq!(b.tlv(kind, &[value]).finish(), Err(error), "{value:02x?}");
        // it can still be built on purpose
        let mut b = Builder::new(&mut buf, SRC);
        mandatory(&mut b);
        let len = b.tlv(kind, &[value]).finish_without_checks().unwrap();
        assert_eq!(&buf[33..33 + value.len()], value);
        assert!(len >= MIN_FRAME_LEN);
        // also after `finish` has refused it, and to the same frame
        let mut again = [0; 600];
        let mut b = Builder::new(&mut again, SRC);
        mandatory(&mut b);
        assert_eq!(b.tlv(kind, &[value]).finish(), Err(error));
        assert_eq!(b.finish_without_checks(), Ok(len));
        assert_eq!(again, buf);
    }
    // a VLAN name of 33 octets
    let mut buf = [0; 600];
    let mut b = Builder::new(&mut buf, SRC);
    mandatory(&mut b);
    b.org(DOT1, 3, &[&[0, 5, 33][..], &[b'v'; 33]].concat());
    assert_eq!(b.finish(), Err(Error::InvalidTlv(127)));
    // an unknown organisation's TLV, and an IEEE one this crate doesn't know, are fine
    let mut buf = [0; 600];
    let mut b = Builder::new(&mut buf, SRC);
    mandatory(&mut b);
    b.org([0, 0, 0x5E], 2, &[4, 0, 5]).org(DOT1, 9, &[1, 2, 3]);
    assert!(b.finish().is_ok());
}

#[test]
fn c9_2_7_7_2_c_a_tlv_in_error_is_discarded_and_the_rest_of_the_lldpdu_kept() {
    // 8.5.8.3's error, and the two of the Port And Protocol VLAN ID TLV: the neighbour is still
    // reported, with the TLVs around them
    for bad in [
        tlv(7, &[0x00, 0x04, 0x00, 0x10]),
        org(DOT1, 2, &[0x04, 0, 5]),
        org(DOT1, 2, &[0x06, 0x0F, 0xFF]),
    ] {
        let n = Neighbor::parse(&lldpdu(&[tlv(5, b"sw"), bad, org(DOT1, 1, &[0, 21])])).unwrap();
        assert_eq!(
            (text(n.system_name.as_bytes()), n.port_vlan),
            ("sw", Some(21))
        );
    }
}

// ---- 9.2.7.7.2 b), d), e): lengths that disagree with the format ----

#[test]
fn c9_2_7_7_2_b_a_tlv_too_short_for_its_fields_is_not_decoded() {
    assert_eq!(
        RawTlv {
            kind: 7,
            value: &[0, 4, 0]
        }
        .decode(),
        Err(Error::BadTlv(7))
    );
    assert_eq!(
        RawTlv {
            kind: 8,
            value: &[5, 1, 10, 0, 0, 1, 2, 0, 0, 0, 1]
        }
        .decode(),
        Err(Error::BadTlv(8))
    ); // no OID length
    assert_eq!(
        RawTlv {
            kind: 127,
            value: &[0x00, 0x80, 0xC2]
        }
        .decode(),
        Err(Error::BadTlv(127))
    ); // no subtype
    for (oui, subtype, short) in [
        (DOT1, 1, &[0u8][..]),
        (DOT1, 2, &[6, 0]),
        (DOT1, 3, &[0, 21]),
        (DOT1, 3, &[0, 21, 4, b'a']),
        (DOT3, 1, &[3, 0x6C, 0, 0]),
        (DOT3, 2, &[7, 1]),
        (DOT3, 3, &[1, 0, 0, 0]),
        (DOT3, 4, &[5]),
    ] {
        assert_eq!(
            org_of(oui, subtype, short),
            OrgTlv::Other,
            "{oui:02x?} {subtype} {short:02x?}"
        );
    }
}

#[test]
fn c9_2_7_7_2_b_a_tlv_too_short_for_its_fields_discards_the_lldpdu() {
    for short in [
        tlv(7, &[0, 4]),
        tlv(8, &[5, 1, 10, 0, 0, 1]),
        tlv(127, &[0x00, 0x80]),
        org(DOT1, 1, &[5]),
        org(DOT3, 4, &[5]),
        org(DOT3, 1, &[3, 0x6C]),
    ] {
        assert!(
            Neighbor::parse(&lldpdu(&[tlv(5, b"sw"), short.clone()])).is_err(),
            "{short:02x?}"
        );
    }
}

#[test]
fn c9_2_7_7_2_d_a_tlv_longer_than_its_format_allows_is_discarded() {
    for long in [
        tlv(4, &[b'p'; 256]),
        tlv(5, &[b'n'; 300]),
        tlv(6, &[b'd'; 511]),
        tlv(7, &[0, 4, 0, 4, 9, 9]),
        mgmt(&[1, 10, 0, 0, 1], 2, 1, &[0x2B; 129]),
    ] {
        let f = lldpdu(&[long.clone(), org(DOT1, 1, &[0, 21])]);
        assert!(nth(&f, 3).is_err(), "type {} is decoded", long[0] >> 1);
        let n = Neighbor::parse(&f).expect("the LLDPDU itself is kept");
        assert!(
            n.port_description.is_empty()
                && n.system_name.is_empty()
                && n.system_description.is_empty()
                && n.management_ip.is_none()
        );
        assert_eq!(n.port_vlan, Some(21)); // the next TLV is found by the length
    }
}

#[test]
fn c9_2_7_7_2_e_a_mandatory_tlv_that_runs_past_the_end_of_the_frame_invalidates_it() {
    let whole = frame(&[chassis(), port(), ttl(120)]);
    for cut in 14..whole.len() {
        assert!(Neighbor::parse(&whole[..cut]).is_err(), "cut at {cut}");
    }
}

#[test]
fn c9_2_7_7_2_e_an_optional_tlv_that_runs_past_the_end_of_the_frame_is_discarded_alone() {
    let whole = frame(&[
        chassis(),
        port(),
        ttl(120),
        tlv(5, b"sw"),
        tlv(6, b"a switch"),
    ]);
    let name_end = 14 + 9 + 4 + 4 + 4;
    for cut in name_end + 1..whole.len() {
        let n =
            Neighbor::parse(&whole[..cut]).expect("the complete TLVs still describe a neighbour");
        assert_eq!(
            (
                text(n.system_name.as_bytes()),
                n.system_description.is_empty()
            ),
            ("sw", true),
            "cut at {cut}"
        );
    }
}

// ---- 8.5.9: Management Address ----

#[test]
fn c8_5_9_management_address_fields_and_their_bounds() {
    // Figure 8-11: the address string is its subtype and 1 to 31 octets of address; the OID is
    // 0 to 128 octets; 9 to 167 octets in all
    let f = lldpdu(&[
        mgmt(&[1, 192, 0, 2, 10], 2, 7, &[]),
        mgmt(&[6, 0, 0, 0x5E, 0, 0x53, 1], 3, 0x0001_0002, &[0x2B, 6, 1]),
        mgmt(
            &[
                2, 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ],
            1,
            0,
            &[],
        ),
        mgmt(&[0, 9], 1, 0, &[]),
        mgmt(&[7u8; 32], 1, 0, &[0x2B; 128]),
    ]);
    assert_eq!(
        nth(&f, 3),
        Ok(Tlv::ManagementAddress(ManagementAddress {
            family: AddressFamily::Ipv4,
            address: &[192, 0, 2, 10],
            interface_numbering: InterfaceNumbering::IfIndex,
            interface_number: 7,
            oid: &[]
        }))
    );
    assert_eq!(
        nth(&f, 4),
        Ok(Tlv::ManagementAddress(ManagementAddress {
            family: AddressFamily::All802,
            address: &[0, 0, 0x5E, 0, 0x53, 1],
            interface_numbering: InterfaceNumbering::SystemPortNumber,
            interface_number: 0x0001_0002,
            oid: &[0x2B, 6, 1]
        }))
    );
    assert!(
        matches!(nth(&f, 5), Ok(Tlv::ManagementAddress(a)) if a.family == AddressFamily::Ipv6 && a.address.len() == 16 && a.ipv4().is_none() && a.interface_numbering == InterfaceNumbering::Unknown)
    );
    assert!(
        matches!(nth(&f, 6), Ok(Tlv::ManagementAddress(a)) if a.address == [9] && a.oid.is_empty())
    );
    assert!(
        matches!(nth(&f, 7), Ok(Tlv::ManagementAddress(a)) if a.address.len() == 31 && a.oid.len() == 128)
    );
    let lens: Vec<usize> = Frame::new(&f)
        .unwrap()
        .tlvs()
        .skip(6)
        .take(2)
        .map(|t| t.unwrap().value.len())
        .collect();
    assert_eq!(lens, [9, 167]); // the shortest and the longest
    // 8.5.9.9 b): several may be sent; the digest takes the first IPv4 one
    assert_eq!(
        Neighbor::parse(&f).unwrap().management_ip,
        Some([192, 0, 2, 10])
    );
    // out of bounds: no address after the subtype, no address string at all, a string length
    // or an OID length that runs past the TLV, an address string over 32 octets
    for bad in [
        &[1u8, 1, 2, 0, 0, 0, 1, 0][..],
        &[0, 2, 0, 0, 0, 1, 0],
        &[9, 1, 10, 0, 0, 1, 2, 0, 0, 0, 1, 0],
        &[5, 1, 10, 0, 0, 1, 2, 0, 0, 0, 1, 3, 0x2B, 6],
    ] {
        assert_eq!(
            RawTlv {
                kind: 8,
                value: bad
            }
            .decode(),
            Err(Error::BadTlv(8)),
            "{bad:02x?}"
        );
    }
    let mut long = vec![33u8, 1];
    long.extend_from_slice(&[7; 32]);
    long.extend_from_slice(&[1, 0, 0, 0, 0, 0]);
    assert_eq!(
        RawTlv {
            kind: 8,
            value: &long
        }
        .decode(),
        Err(Error::BadTlv(8))
    );
}

#[test]
fn c8_5_9_9_f_a_management_address_tlv_of_the_wrong_length_ends_processing() {
    let wrong = tlv(8, &[5, 1, 10, 0, 0, 1, 2, 0, 0, 0, 1, 0, 9, 9]);
    assert!(!matches!(
        RawTlv {
            kind: 8,
            value: &wrong[2..]
        }
        .decode(),
        Ok(Tlv::ManagementAddress(_))
    ));
    if let Ok(n) = Neighbor::parse(&lldpdu(&[tlv(4, b"port 1"), wrong, tlv(5, b"sw")])) {
        assert_eq!(n.management_ip, None);
        assert!(n.system_name.is_empty(), "the TLV after it was processed");
    }
}

#[test]
fn a_management_address_of_0_0_0_0_is_passed_over() {
    let f = built(|b| {
        mandatory(b);
        b.management_ipv4([0; 4], 1)
            .management_ipv4([10, 0, 0, 1], 1);
    })
    .unwrap();
    assert_eq!(
        Neighbor::parse(&f).unwrap().management_ip,
        Some([10, 0, 0, 1])
    );
}

#[test]
fn c8_5_9_the_builder_writes_an_ip_management_address_with_an_ifindex_and_no_oid() {
    let f = built(|b| {
        mandatory(b);
        b.management_ipv4([192, 0, 2, 10], 3);
    })
    .unwrap();
    // type 8, length 12 (5 + 0 + 7): string length 5, subtype 1 (IPv4), the address, numbering
    // subtype 2 (ifIndex), the interface number, OID length 0 (8.5.9.7: no OID provided)
    assert_eq!(
        &f[31..45],
        &[0x10, 12, 5, 1, 192, 0, 2, 10, 2, 0, 0, 0, 3, 0]
    );
    // IPv6: length 24, string length 17, subtype 2
    let ip = [0x20, 1, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10];
    let f = built(|b| {
        mandatory(b);
        b.management_ipv6(ip, 3);
    })
    .unwrap();
    assert_eq!(&f[31..35], &[0x10, 24, 17, 2]);
    assert_eq!(&f[35..51], &ip);
    assert_eq!(&f[51..57], &[2, 0, 0, 0, 3, 0]);
    // 8.5.9.4 b): with no other address, the MAC address should be sent, as family 6 (all802)
    let f = built(|b| {
        mandatory(b);
        b.tlv(
            kind::MANAGEMENT_ADDRESS,
            &[&[7, 6], &SRC, &[2, 0, 0, 0, 1, 0]],
        );
    })
    .unwrap();
    assert!(
        matches!(nth(&f, 3), Ok(Tlv::ManagementAddress(a)) if a.family == AddressFamily::All802 && a.address == SRC && a.interface_number == 1)
    );
    assert_eq!(Neighbor::parse(&f).unwrap().management_ip, None);
}

// ---- 8.6 and 9.2.7.7.1 f), g): organisationally specific and reserved TLVs ----

#[test]
fn c8_6_1_an_organizationally_specific_tlv_is_an_oui_a_subtype_and_up_to_507_octets() {
    let f = built(|b| {
        mandatory(b);
        b.org([0x00, 0x12, 0xBB], 1, &[0x00, 0x0F, 0x01])
            .org([0xAA, 0xBB, 0xCC], 200, &[]);
    })
    .unwrap();
    assert_eq!(
        &f[31..40],
        &[0xFE, 7, 0x00, 0x12, 0xBB, 1, 0x00, 0x0F, 0x01]
    ); // Figure 8-12
    assert_eq!(&f[40..46], &[0xFE, 4, 0xAA, 0xBB, 0xCC, 200]);
    assert_eq!(
        nth(&f, 3),
        Ok(Tlv::Org(Org {
            oui: oui::TIA_MED,
            subtype: 1,
            data: &[0x00, 0x0F, 0x01]
        }))
    );
    assert_eq!(
        nth(&f, 4),
        Ok(Tlv::Org(Org {
            oui: [0xAA, 0xBB, 0xCC],
            subtype: 200,
            data: &[]
        }))
    );
    assert!(
        built(|b| {
            mandatory(b);
            b.org(DOT1, 9, &[0u8; 507]);
        })
        .is_ok()
    );
    assert_eq!(
        built(|b| {
            mandatory(b);
            b.org(DOT1, 9, &[0u8; 508]);
        }),
        Err(Error::NoSpace)
    );
    assert_eq!((oui::IEEE_8021, oui::IEEE_8023), (DOT1, DOT3));
}

#[test]
fn c9_2_7_7_1_f_g_unrecognised_tlvs_are_assumed_valid_and_handed_back_whole() {
    let f = lldpdu(&[
        tlv(9, b"reserved"),
        tlv(126, &[]),
        org([0xAA, 0xBB, 0xCC], 1, &[1, 2, 3]),
        org(DOT1, 0, &[1]),
        org(DOT1, 200, &[]),
        org(DOT3, 0, &[1, 2]),
        tlv(5, b"sw"),
    ]);
    assert_eq!(
        nth(&f, 3),
        Ok(Tlv::Unknown(RawTlv {
            kind: 9,
            value: b"reserved"
        }))
    );
    assert_eq!(
        nth(&f, 4),
        Ok(Tlv::Unknown(RawTlv {
            kind: 126,
            value: &[]
        }))
    );
    assert_eq!(
        nth(&f, 5),
        Ok(Tlv::Org(Org {
            oui: [0xAA, 0xBB, 0xCC],
            subtype: 1,
            data: &[1, 2, 3]
        }))
    );
    for i in 5..9 {
        assert!(
            matches!(nth(&f, i), Ok(Tlv::Org(o)) if o.decode() == OrgTlv::Other),
            "tlv {i}"
        );
    }
    assert_eq!(
        text(Neighbor::parse(&f).unwrap().system_name.as_bytes()),
        "sw"
    ); // the TLVs after them are still read
    for k in 9..=126u8 {
        assert!(
            matches!(
                RawTlv {
                    kind: k,
                    value: &[1]
                }
                .decode(),
                Ok(Tlv::Unknown(_))
            ),
            "type {k}"
        );
    }
}

// ---- IEEE Std 802.1Q-2022 Annex D: the IEEE 802.1 TLVs ----

#[test]
fn q_d2_1_port_vlan_id() {
    assert_eq!(org_of(DOT1, 1, &[0x00, 0x15]), OrgTlv::PortVlanId(21));
    assert_eq!(org_of(DOT1, 1, &[0x0F, 0xFE]), OrgTlv::PortVlanId(4094));
    assert_eq!(org_of(DOT1, 1, &[0, 0]), OrgTlv::PortVlanId(0)); // D.2.1.1: not known, or not supported
    let f = built(|b| {
        mandatory(b);
        b.port_vlan_id(VlanId::new(21).unwrap());
    })
    .unwrap();
    assert_eq!(&f[31..39], &[0xFE, 6, 0x00, 0x80, 0xC2, 1, 0x00, 0x15]); // Figure D-1
    assert_eq!(Neighbor::parse(&f).unwrap().port_vlan, Some(21));
}

#[test]
fn q_d2_1_a_vlan_id_is_1_to_4094_and_none_is_sent_as_0() {
    for vlan in 0..=u16::MAX {
        let id = VlanId::new(vlan);
        assert_eq!(
            id.map(VlanId::get),
            (1..=4094).contains(&vlan).then_some(vlan)
        );
    }
    let f = built(|b| {
        mandatory(b);
        b.no_port_vlan_id();
    })
    .unwrap();
    assert_eq!(&f[31..39], &[0xFE, 6, 0x00, 0x80, 0xC2, 1, 0, 0]);
    assert_eq!(Neighbor::parse(&f).unwrap().port_vlan, None);
}

#[test]
fn q_d2_1_a_port_vlan_id_that_no_port_may_have_is_reported_as_sent() {
    // Table 9-2 reserves VID FFF, which "shall not be configured as a PVID". Annex D gives a
    // receiver no error rule for it, and at least one Ubiquiti switch sends it, so the value is
    // reported as sent.
    assert_eq!(org_of(DOT1, 1, &[0x0F, 0xFF]), OrgTlv::PortVlanId(4095));
    let n = Neighbor::parse(&lldpdu(&[org(DOT1, 1, &[0x0F, 0xFF]), tlv(5, b"sw")])).unwrap();
    assert_eq!(
        (n.port_vlan, text(n.system_name.as_bytes())),
        (Some(4095), "sw")
    );
}

#[test]
fn q_d2_2_port_and_protocol_vlan_id() {
    // Table D-2: bit 1 supported, bit 2 enabled (this table numbers bits from 0)
    assert_eq!(
        org_of(DOT1, 2, &[0x06, 0x00, 0x05]),
        OrgTlv::PortAndProtocolVlanId {
            flags: 0x06,
            vlan: 5
        }
    );
    assert_eq!(
        org_of(DOT1, 2, &[0x02, 0x0F, 0xFE]),
        OrgTlv::PortAndProtocolVlanId {
            flags: 0x02,
            vlan: 4094
        }
    );
    assert_eq!(
        org_of(DOT1, 2, &[0x00, 0x00, 0x00]),
        OrgTlv::PortAndProtocolVlanId { flags: 0, vlan: 0 }
    ); // D.2.2.2: none
    // D.2: reserved fields are ignored on receipt, so reserved flag bits are not an error
    assert!(matches!(
        org_of(DOT1, 2, &[0xFF, 0x00, 0x05]),
        OrgTlv::PortAndProtocolVlanId { vlan: 5, .. }
    ));
    assert!(matches!(
        org_of(DOT1, 2, &[0xF9, 0x00, 0x00]),
        OrgTlv::PortAndProtocolVlanId { vlan: 0, .. }
    ));
}

#[test]
fn q_d2_2_3_port_and_protocol_vlan_id_error_conditions() {
    // b) enabled but not supported; c) a PPVID over 4094: the TLV is in error and discarded
    for bad in [
        &[0x04u8, 0x00, 0x05][..],
        &[0x06, 0x0F, 0xFF],
        &[0x06, 0xFF, 0xFF],
        &[0x02, 0x10, 0x00],
    ] {
        assert!(
            !matches!(org_of(DOT1, 2, bad), OrgTlv::PortAndProtocolVlanId { .. }),
            "{bad:02x?}"
        );
    }
}

#[test]
fn q_d2_3_vlan_name() {
    // Figure D-3: VLAN ID, name length, 0 to 32 octets of name
    assert_eq!(
        org_of(DOT1, 3, &[0x00, 0x15, 1, b'a']),
        OrgTlv::VlanName {
            vlan: 21,
            name: b"a"
        }
    );
    assert_eq!(
        org_of(DOT1, 3, &[0x00, 0x15, 0]),
        OrgTlv::VlanName {
            vlan: 21,
            name: b""
        }
    ); // D.2.3.3: the VLAN has no name
    let name = [b'v'; 32];
    let data = [&[0x0F, 0xFE, 32][..], &name[..]].concat();
    assert_eq!(
        org_of(DOT1, 3, &data),
        OrgTlv::VlanName {
            vlan: 4094,
            name: &name
        }
    );
    // D.2.3.1: the whole string is the name + 7 octets (7 to 39)
    let f = lldpdu(&[org(DOT1, 1, &[0x0F, 0xFE]), org(DOT1, 3, &data)]);
    assert_eq!(
        Frame::new(&f)
            .unwrap()
            .tlvs()
            .nth(4)
            .unwrap()
            .unwrap()
            .value
            .len(),
        39
    );
    let n = Neighbor::parse(&f).unwrap();
    assert_eq!(
        (n.port_vlan, n.port_vlan_name.as_bytes()),
        (Some(4094), &name[..])
    ); // the longest name fits the digest
    assert_eq!(VLAN_NAME_LEN, 32);
    // D.2.3.5: several may be sent, each for a different VLAN; the digest names the port's own
    let f = lldpdu(&[
        org(DOT1, 1, &[0, 21]),
        org(DOT1, 3, &[0, 1, 2, b'i', b't']),
        org(DOT1, 3, &[0, 21, 2, b'a', b'v']),
        org(DOT1, 3, &[0, 22, 2, b'x', b'y']),
    ]);
    assert_eq!(
        text(Neighbor::parse(&f).unwrap().port_vlan_name.as_bytes()),
        "av"
    );
}

#[test]
fn q_d2_3_a_vlan_name_over_32_octets_is_discarded() {
    let data = [&[0x00, 0x15, 33][..], &[b'v'; 33][..]].concat();
    assert!(!matches!(org_of(DOT1, 3, &data), OrgTlv::VlanName { .. }));
    let n = Neighbor::parse(&lldpdu(&[
        org(DOT1, 1, &[0, 21]),
        org(DOT1, 3, &data),
        tlv(5, b"sw"),
    ]))
    .expect("the LLDPDU itself is kept");
    assert!(n.port_vlan_name.is_empty());
    assert_eq!(
        (n.port_vlan, text(n.system_name.as_bytes())),
        (Some(21), "sw")
    );
}

#[test]
fn q_d2_4_protocol_identity() {
    // Figure D-4: a length, then the first octets of the protocol's frames (here spanning
    // tree's: 802.3 length, LLC, protocol ID and version, as in D.2.4.3's example)
    let stp = [8u8, 0x00, 0x26, 0x42, 0x42, 0x03, 0x00, 0x00, 0x00];
    assert_eq!(org_of(DOT1, 4, &stp), OrgTlv::ProtocolIdentity(&stp[1..]));
    assert_eq!(
        org_of(DOT1, 4, &[2, 0x88, 0x09, 9, 9]),
        OrgTlv::ProtocolIdentity(&[0x88, 0x09])
    );
    assert_eq!(org_of(DOT1, 4, &[3, 0x88, 0x09]), OrgTlv::Other); // the length runs past the TLV
}

#[test]
fn q_d2_5_d2_6_vid_usage_digest_and_management_vid() {
    assert_ne!(org_of(DOT1, 5, &[0xDE, 0xAD, 0xBE, 0xEF]), OrgTlv::Other); // D.2.5.1: a CRC-32, so four octets
    assert_ne!(org_of(DOT1, 6, &[0x00, 0x64]), OrgTlv::Other); // Figure D-6: the management VID
    assert_ne!(org_of(DOT1, 6, &[0x00, 0x00]), OrgTlv::Other); // D.2.6.1: 0 = none provisioned
}

#[test]
fn q_d1_tlvs_of_the_other_sets_are_handed_back_undecoded() {
    // Table D-1: congestion notification (8), DCBX (9 to C, 10) and EVB (D, E) are separate
    // sets, which the crate doesn't claim; subtype 0 and F are not assigned
    for subtype in [0u8, 8, 9, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10] {
        assert_eq!(
            org_of(DOT1, subtype, &[0u8; 25]),
            OrgTlv::Other,
            "subtype {subtype}"
        );
    }
    let f = lldpdu(&[org(DOT1, 0x0B, &[0x08, 0x00]), tlv(5, b"sw")]);
    assert_eq!(
        nth(&f, 3),
        Ok(Tlv::Org(Org {
            oui: DOT1,
            subtype: 0x0B,
            data: &[0x08, 0x00]
        }))
    );
    assert_eq!(
        text(Neighbor::parse(&f).unwrap().system_name.as_bytes()),
        "sw"
    );
}

// ---- IEEE Std 802.3-2022 Clause 79: the IEEE 802.3 TLVs ----

#[test]
fn e79_1_1_an_lldp_frame_is_padded_to_the_minimum_and_holds_at_most_1500_octets() {
    // Figure 79-1: LLDPDU and pad together are 46 to 1500 octets, after a 14-octet header
    assert_eq!((MIN_FRAME_LEN, MAX_LLDPDU_LEN), (14 + 46, 1500));
    let f = built(|b| {
        b.chassis_mac(SRC).port_mac(SRC).ttl(121);
    })
    .unwrap();
    assert_eq!(f.len(), 60);
    assert!(f[38..].iter().all(|&b| b == 0));
}

#[test]
fn e79_3_1_mac_phy_configuration_status() {
    // Figure 79-2: auto-negotiation support/status, advertised capability, operational MAU type
    assert_eq!(
        org_of(DOT3, 1, &[0x03, 0x6C, 0x00, 0x00, 0x10]),
        OrgTlv::MacPhy {
            autoneg: 3,
            pmd_caps: 0x6C00,
            mau_type: MauType::Base100TxFull
        }
    );
    assert_eq!(
        org_of(DOT3, 1, &[0x01, 0x00, 0x00, 0x00, 29]),
        OrgTlv::MacPhy {
            autoneg: 1,
            pmd_caps: 0,
            mau_type: MauType::Base1000THalf
        }
    ); // 79.3.1.3's example
    // Table 79-2: bit 0 = supported, bit 1 = enabled (this clause numbers bits from 0)
    // enabled but not supported (2) can be received, but not built with `mac_phy`
    assert!(matches!(
        org_of(DOT3, 1, &[2, 0x6C, 0x00, 0x00, 0x10]),
        OrgTlv::MacPhy { autoneg: 2, .. }
    ));
    for (autoneg, want) in [
        (AutoNeg::Unsupported, 0u8),
        (AutoNeg::Disabled, 1),
        (AutoNeg::Enabled, 3),
    ] {
        let f = built(|b| {
            mandatory(b);
            b.mac_phy(autoneg, 0x6C00, MauType::Base100TxFull);
        })
        .unwrap();
        assert_eq!(
            &f[31..42],
            &[0xFE, 9, 0x00, 0x12, 0x0F, 1, want, 0x6C, 0x00, 0x00, 0x10]
        );
    }
    // 79.3.1.2: ifMauAutoNegCapAdvertisedBits with "bit zero the high order bit": 10BASE-T is
    // bit 1, 10BASE-T full duplex 2, 100BASE-TX 4, 100BASE-TX full duplex 5
    assert_eq!(
        0x6C00u16,
        (0x8000 >> 1) | (0x8000 >> 2) | (0x8000 >> 4) | (0x8000 >> 5)
    );
}

#[test]
fn e79_3_1_a_mac_phy_tlv_of_all_zeros_is_valid() {
    // No auto-negotiation, nothing advertised, and a MAU type of zero, which 79.3.1.3 assigns
    // to MAU types not in the list. Some AV-over-IP units send this.
    assert_eq!(
        org_of(DOT3, 1, &[0, 0, 0, 0, 0]),
        OrgTlv::MacPhy {
            autoneg: 0,
            pmd_caps: 0,
            mau_type: MauType::Unknown
        }
    );
    assert!(Neighbor::parse(&lldpdu(&[org(DOT3, 1, &[0, 0, 0, 0, 0])])).is_ok());
}

#[test]
fn e79_3_2_power_via_mdi() {
    // Table 79-4: bit 0 port class (1 = PSE), bit 1 PSE power supported, bit 2 enabled, bit 3 pair control
    assert_eq!(
        org_of(DOT3, 2, &[0x0F, 1, 0]),
        OrgTlv::PowerViaMdi {
            support: 0x0F,
            power_pair: 1,
            class: 0,
            dll: None,
            ext: None
        }
    );
    assert_eq!(
        org_of(DOT3, 2, &[0x00, 2, 4]),
        OrgTlv::PowerViaMdi {
            support: 0,
            power_pair: 2,
            class: 4,
            dll: None,
            ext: None
        }
    );
    // 79.3.2.1.2 to .4: what a PD sends in the other bits is undefined, so only the port class
    // bit says which end this is
    for (support, pse) in [
        (0x07u8, true),
        (0x01, true),
        (0x0F, true),
        (0x00, false),
        (0x06, false),
        (0x0E, false),
    ] {
        let n = Neighbor::parse(&lldpdu(&[org(DOT3, 2, &[support, 1, 0])])).unwrap();
        assert_eq!(n.power_sourcing, pse, "support {support:02x}");
    }
    assert!(!Neighbor::parse(&lldpdu(&[])).unwrap().power_sourcing);
    // Figure 79-3: the string is 7 octets (basic fields), 12 (with the DLL classification
    // extension) or 29 (with the Type 3 and Type 4 extension); the basic fields lead in each
    for len in [7usize, 12, 29] {
        let mut data = vec![0x07u8, 1, 4];
        data.extend(std::iter::repeat_n(0xA5, len - 7));
        let f = lldpdu(&[org(DOT3, 2, &data)]);
        assert_eq!(
            Frame::new(&f)
                .unwrap()
                .tlvs()
                .nth(3)
                .unwrap()
                .unwrap()
                .value
                .len(),
            len
        );
        assert!(
            matches!(org_of(DOT3, 2, &data), OrgTlv::PowerViaMdi { support: 7, power_pair: 1, class: 4, dll, ext } if dll.is_some() == (len >= 12) && ext.is_some() == (len == 29))
        );
        let n = Neighbor::parse(&f).unwrap();
        assert!(n.power_sourcing);
        assert_eq!((n.power.is_some(), n.power_ext), (len >= 12, len == 29));
    }
}

#[test]
fn e79_3_2_4_to_6_power_type_source_priority_and_values() {
    use PowerPriority as P;
    use PowerSource as S;
    use PowerType as T;
    let dll = |bits| {
        // Table 79-8 and 79-9: 0x0102 and 0x0304 in units of 0.1 W
        match org_of(DOT3, 2, &[0, 1, 1, bits, 1, 2, 3, 4]) {
            OrgTlv::PowerViaMdi { dll: Some(d), .. } => d,
            other => panic!("{other:?}"),
        }
    };
    // Table 79-7: bits 7:6 the type, 5:4 the source, 3 reserved, 2 PD 4PID, 1:0 the priority
    for bits in 0..=255u8 {
        let d = dll(bits);
        let power_type = [T::Type2Pse, T::Type2Pd, T::Type1Pse, T::Type1Pd][usize::from(bits >> 6)];
        let pse = [S::Unknown, S::Primary, S::Backup, S::Reserved];
        let pd = [S::Unknown, S::Pse, S::Reserved, S::PseAndLocal];
        let source = if bits & 0x40 == 0 { pse } else { pd }[usize::from(bits >> 4 & 3)];
        let priority = [P::Unknown, P::Critical, P::High, P::Low][usize::from(bits & 3)];
        let four_pair = bits & 0x04 != 0;
        let (requested, allocated) = (0x0102, 0x0304);
        let want = DllPower {
            power_type,
            source,
            four_pair,
            priority,
            requested,
            allocated,
        };
        assert_eq!(d, want, "{bits:02x}");
    }
}

#[test]
fn e79_3_2_7_to_13_type_3_and_4_extension() {
    let mut data = vec![0x07, 1, 5, 0x10, 0, 1, 0, 2]; // the first fields
    data.extend([0, 3, 0, 4, 0, 5, 0, 6]); // asked for on A and B, allowed on A and B
    data.extend([0x87, 0xF6]); // 4-pair to a single-signature device, alternative A: class 6
    data.extend([0x02, 0x02, 0x58, 0x04]); // setup, the most available, Autoclass
    data.extend([0x74, 0x00, 0x3C]); // power down (0x1D in the top 6 bits), 60 s
    fn ext(data: &[u8]) -> Option<PowerExt<'_>> {
        match org_of(DOT3, 2, data) {
            OrgTlv::PowerViaMdi { ext, .. } => ext,
            other => panic!("{other:?}"),
        }
    }
    let e = ext(&data).unwrap();
    assert_eq!((e.requested_a(), e.requested_b()), (3, 4));
    assert_eq!((e.allocated_a(), e.allocated_b()), (5, 6));
    assert_eq!((e.status(), e.setup()), (0x87F6, 2));
    assert_eq!((e.max_available(), e.autoclass()), (600, 4));
    assert_eq!(e.power_down(), 0x74003C);
    assert_eq!((e.class(), e.power_down_s()), (Some(6), Some(60)));
    // Table 79-14: 0 and 9 to 14 are reserved, 15 is a dual-signature device
    for n in 0..16u8 {
        data[17] = 0xF0 | n;
        let class = ext(&data).unwrap().class();
        assert_eq!(class, (1..=8).contains(&n).then_some(n));
    }
    // Table 79-18: any other request value is ignored; the time has 18 bits
    data[22..].copy_from_slice(&[0x77, 0xFF, 0xFF]);
    assert_eq!(ext(&data).unwrap().power_down_s(), Some(262_143));
    data[22] = 0x70;
    assert_eq!(ext(&data).unwrap().power_down_s(), None);
    // one octet short: only the first fields count. Octets after it: ignored
    assert_eq!(ext(&data[..24]), None);
    data.push(9);
    assert!(ext(&data).is_some());
}

/// A powered device's request, and the octets of Table 79-7 to 79-15 that say it.
#[test]
fn e79_3_2_a_powered_device_asks_for_power() {
    let power = PdPower {
        class: PdClass::Type2Class4,
        source: PdSource::Pse,
        four_pair: false,
        priority: PowerPriority::High,
        requested: PowerValue::new(255).unwrap(),
        allocated: 130,
    };
    let sent = |power: &PdPower, extended: bool| {
        let f = built(|b| {
            mandatory(b);
            if extended {
                b.power_pd_extended(power);
            } else {
                b.power_pd(power);
            }
        })
        .unwrap();
        let frame = Frame::new(&f).unwrap();
        frame.tlvs().nth(3).unwrap().unwrap().value[4..].to_vec()
    };
    let basic = [0, 1, 5, 0x52, 0, 255, 0, 130];
    assert_eq!(sent(&power, false), basic);
    // 79.3.2: types 1 and 2 shall not send the extension
    assert_eq!(sent(&power, true), basic);

    // every type and class: type 1 says so, and the others say type 2 (79.3.2.4.1)
    use PdClass::*;
    for (class, type1, number, setup) in [
        (Type1Class0, true, 0, None),
        (Type1Class1, true, 1, None),
        (Type1Class2, true, 2, None),
        (Type1Class3, true, 3, None),
        (Type2Class4, false, 4, None),
        (Type3Class1, false, 1, Some(0x04)),
        (Type3Class2, false, 2, Some(0x04)),
        (Type3Class3, false, 3, Some(0x04)),
        (Type3Class4, false, 4, Some(0x04)),
        (Type3Class5, false, 5, Some(0x04)),
        (Type3Class6, false, 6, Some(0x04)),
        (Type4Class7, false, 7, Some(0x08)),
        (Type4Class8, false, 8, Some(0x08)),
    ] {
        let power = PdPower {
            class,
            source: PdSource::PseAndLocal,
            four_pair: true,
            priority: PowerPriority::Low,
            ..power
        };
        // Table 79-6: class 4 and above are one value
        let mut want = vec![0, 1, [1, 2, 3, 4, 5, 5, 5, 5, 5][usize::from(number)]];
        want.push(if type1 { 0xF7 } else { 0x77 });
        want.extend([0, 255, 0, 130]);
        assert_eq!(sent(&power, false), want);
        if let Some(setup) = setup {
            want.extend([0; 8]); // nothing on A and B
            want.extend([0x13, 0xF0 | number]); // powered, single-signature, its class
            want.push(setup);
            want.extend([0; 6]); // the most available, Autoclass, power down
            assert_eq!(want.len(), 25);
        }
        assert_eq!(sent(&power, true), want, "{class:?}");
    }
    for (priority, bits) in [
        (PowerPriority::Unknown, 0),
        (PowerPriority::Critical, 1),
        (PowerPriority::High, 2),
        (PowerPriority::Low, 3),
    ] {
        let source = PdSource::Unknown;
        let power = PdPower {
            priority,
            source,
            ..power
        };
        assert_eq!(sent(&power, false)[3], 0x40 | bits);
    }
    // the values a request may have
    for tenths in [0, 1000, u16::MAX] {
        assert_eq!(PowerValue::new(tenths), None);
    }
    assert_eq!(PowerValue::new(999).map(PowerValue::get), Some(999));
}

#[test]
fn a_supplying_device_grants_a_request_it_has_seen() {
    let ask = PowerValue::new(220).unwrap();
    for (support, bits, requested, allocated, granted) in [
        (0x07, 0x10, 220u16, 220u16, true),
        (0x07, 0x90, 220, 255, true),
        (0x07, 0x10, 220, 130, false), // it allows less
        (0x07, 0x10, 130, 255, false), // it hasn't seen this request yet
        (0x00, 0x50, 220, 220, false), // another powered device
        (0x07, 0x10, 220, 999, true),
        (0x07, 0x10, 220, 1000, false), // Table 79-9: the valid values end at 999
        (0x07, 0x10, 220, u16::MAX, false),
    ] {
        let (r, a) = (requested.to_be_bytes(), allocated.to_be_bytes());
        let data = [support, 1, 5, bits, r[0], r[1], a[0], a[1]];
        let n = Neighbor::parse(&lldpdu(&[org(DOT3, 2, &data)])).unwrap();
        assert_eq!(n.power.unwrap().grants(ask), granted, "{data:?}");
    }
}

#[test]
fn e79_3_3_link_aggregation() {
    // Deprecated here in favour of IEEE 802.1 subtype 7, but still sent. Table 79-19: bit 0
    // capable, bit 1 in an aggregation; then the aggregated port ID
    assert_eq!(
        org_of(DOT3, 3, &[0x03, 0x00, 0x00, 0x02, 0x58]),
        OrgTlv::LinkAggregation {
            status: 3,
            port_id: 600
        }
    );
    assert_eq!(
        org_of(DOT3, 3, &[0x01, 0, 0, 0, 0]),
        OrgTlv::LinkAggregation {
            status: 1,
            port_id: 0
        }
    );
    assert_eq!(
        org_of(DOT3, 3, &[0x00, 0xFF, 0xFF, 0xFF, 0xFF]),
        OrgTlv::LinkAggregation {
            status: 0,
            port_id: u32::MAX
        }
    );
}

#[test]
fn e79_3_4_maximum_frame_size() {
    assert_eq!(org_of(DOT3, 4, &[0x05, 0xEE]), OrgTlv::MaxFrameSize(1518)); // 79.3.4.1 a): basic frames
    assert_eq!(org_of(DOT3, 4, &[0x05, 0xF2]), OrgTlv::MaxFrameSize(1522)); // b): Q-tagged frames
    assert_eq!(org_of(DOT3, 4, &[0x07, 0xD0]), OrgTlv::MaxFrameSize(2000)); // c): envelope frames
    let f = built(|b| {
        mandatory(b);
        b.max_frame_size(1522);
    })
    .unwrap();
    assert_eq!(&f[31..39], &[0xFE, 6, 0x00, 0x12, 0x0F, 4, 0x05, 0xF2]); // Figure 79-5
    assert_eq!(Neighbor::parse(&f).unwrap().max_frame_size, Some(1522));
}

#[test]
fn e79_3_4_a_frame_size_the_standard_does_not_list_is_reported_as_sent() {
    // The standard has a sender choose among 1518, 1522 and 2000 and gives a receiver no error
    // rule. Netgear M4250s send their jumbo size, and some AV-over-IP units send zero.
    for (bytes, size) in [([0x24u8, 0x00], 9216u16), ([0x00, 0x00], 0)] {
        assert_eq!(org_of(DOT3, 4, &bytes), OrgTlv::MaxFrameSize(size));
        let n = Neighbor::parse(&lldpdu(&[org(DOT3, 4, &bytes), tlv(5, b"sw")])).unwrap();
        assert_eq!(
            (n.max_frame_size, text(n.system_name.as_bytes())),
            ((size != 0).then_some(size), "sw")
        );
    }
}

#[test]
fn e79_3_tlvs_the_crate_does_not_decode_are_handed_back_whole() {
    // Table 79-1: EEE (5), EEE fast wake (6), Additional Ethernet Capabilities (7) and Power
    // Via MDI Measurements (8); 79.5.3 makes each TLV optional. 0 and 9 up are reserved.
    for subtype in [0u8, 5, 6, 7, 8, 9, 255] {
        assert_eq!(
            org_of(DOT3, subtype, &[0u8; 26]),
            OrgTlv::Other,
            "subtype {subtype}"
        );
    }
    let eee = [0x00u8, 0x11, 0x00, 0x11, 0x00, 0x11, 0x00, 0x11, 0x00, 0x11];
    let f = lldpdu(&[org(DOT3, 5, &eee), tlv(5, b"sw")]);
    assert_eq!(
        nth(&f, 3),
        Ok(Tlv::Org(Org {
            oui: DOT3,
            subtype: 5,
            data: &eee
        }))
    );
    assert_eq!(
        text(Neighbor::parse(&f).unwrap().system_name.as_bytes()),
        "sw"
    );
}

#[test]
fn octets_beyond_the_fields_a_receiver_knows_are_ignored_in_organizationally_specific_tlvs() {
    // How these TLVs grow: Power Via MDI went from 7 octets to 12 to 29 (79.3.2), and 79.3.7.1
    // says of its own TLV that additional octets shall be ignored. So the known fields are
    // read from the front. (802.1AB-2005 10.3.2.1 b) said this of every TLV; see
    // spec/README.md for how 802.1AB-2016 9.2.7.7.2 d) could be read to say otherwise.)
    let f = lldpdu(&[
        org(DOT1, 1, &[0, 21, 9]),
        org(DOT3, 4, &[0x05, 0xEE, 9, 9]),
        org(DOT3, 1, &[3, 0x6C, 0x00, 0, 16, 9]),
        org(DOT3, 2, &[7, 1, 0, 9, 8]),
        org(DOT3, 3, &[1, 0, 0, 0, 7, 9]),
        org(DOT1, 2, &[6, 0, 5, 9]),
        org(DOT1, 3, &[0, 21, 2, b'a', b'v', 9]),
        tlv(5, b"sw"),
    ]);
    let orgs: Vec<OrgTlv> = Frame::new(&f)
        .unwrap()
        .tlvs()
        .filter_map(|t| match t.unwrap().decode() {
            Ok(Tlv::Org(o)) => Some(o.decode()),
            _ => None,
        })
        .collect();
    assert_eq!(orgs[0], OrgTlv::PortVlanId(21));
    assert_eq!(orgs[1], OrgTlv::MaxFrameSize(1518));
    assert_eq!(
        orgs[2],
        OrgTlv::MacPhy {
            autoneg: 3,
            pmd_caps: 0x6C00,
            mau_type: MauType::Base100TxFull
        }
    );
    assert_eq!(
        orgs[3],
        OrgTlv::PowerViaMdi {
            support: 7,
            power_pair: 1,
            class: 0,
            dll: None, // two octets are too few for it
            ext: None
        }
    );
    assert_eq!(
        orgs[4],
        OrgTlv::LinkAggregation {
            status: 1,
            port_id: 7
        }
    );
    assert_eq!(orgs[5], OrgTlv::PortAndProtocolVlanId { flags: 6, vlan: 5 });
    assert_eq!(
        orgs[6],
        OrgTlv::VlanName {
            vlan: 21,
            name: b"av"
        }
    );
    let n = Neighbor::parse(&f).unwrap();
    assert_eq!(
        (
            text(n.system_name.as_bytes()),
            n.port_vlan,
            text(n.port_vlan_name.as_bytes()),
            n.max_frame_size
        ),
        ("sw", Some(21), "av", Some(1518))
    );
}

#[test]
fn c9_2_7_7_1_an_msap_id_is_the_same_from_the_ids_and_from_the_frame() {
    let long = [b'x'; 300];
    let chassis = [
        ChassisId::Mac(SRC),
        ChassisId::Local(&SRC),
        ChassisId::Local(b"a"),
        ChassisId::Local(b"ab"),
        ChassisId::Local(&long),
        ChassisId::Ipv4([192, 0, 2, 1]),
        ChassisId::Ipv6([1; 16]),
    ];
    let port = [
        PortId::Mac(SRC),
        PortId::InterfaceName(b"eth0"),
        PortId::Local(b"eth0"),
        PortId::Local(&long),
        PortId::Ipv4([192, 0, 2, 1]),
        PortId::Ipv6([1; 16]),
    ];
    let mut seen = std::collections::HashSet::new();
    for c in chassis {
        for p in port {
            let f = built(|b| {
                b.chassis_id(c).port_id(p).ttl(120);
            })
            .unwrap();
            let id = MsapId::new(c, p);
            assert_eq!(Neighbor::parse(&f).unwrap().msap_id(), id, "{c:?} {p:?}");
            assert!(seen.insert(id), "{c:?} {p:?}");
        }
    }
}

// LLDP-MED (ANSI/TIA-1057). The tests named `med10_2_2` are for its clause 10.2.2.
const MED: [u8; 3] = [0x00, 0x12, 0xBB]; // 10.1
fn med_caps(bits: u16, device: u8) -> Vec<u8> {
    let [a, b] = bits.to_be_bytes();
    org(MED, 1, &[a, b, device])
}
fn policy_of(optional: &[Vec<u8>], application: Application) -> Option<NetworkPolicy> {
    let f = lldpdu(optional);
    Frame::new(&f).unwrap().network_policy(application)
}
const APPLICATIONS: [Application; 8] = [
    Application::Voice,
    Application::VoiceSignaling,
    Application::GuestVoice,
    Application::GuestVoiceSignaling,
    Application::SoftphoneVoice,
    Application::VideoConferencing,
    Application::StreamingVideo,
    Application::VideoSignaling,
];

#[test]
fn med10_2_2_capabilities() {
    let read = |optional: &[Vec<u8>]| {
        let f = lldpdu(optional);
        Frame::new(&f).unwrap().med_capabilities()
    };
    assert_eq!(read(&[]), None);
    // Table 11: 0 is "not defined", 5 and above are reserved
    for number in 0..=255u8 {
        let device = match number {
            1 => Some(MedDevice::Endpoint),
            2 => Some(MedDevice::MediaEndpoint),
            3 => Some(MedDevice::CommunicationEndpoint),
            4 => Some(MedDevice::NetworkConnectivity),
            _ => None,
        };
        let supported = 0x8021;
        let want = MedCapabilities { device, supported };
        assert_eq!(read(&[med_caps(0x8021, number)]), Some(want));
        if let Some(d) = device {
            assert_eq!(d.number(), number);
        }
    }
    // too short: there is no LLDP-MED here, but the rest of the frame counts
    assert_eq!(read(&[org(MED, 1, &[0, 3])]), None);
    assert!(Neighbor::parse(&lldpdu(&[org(MED, 1, &[0, 3])])).is_ok());
    // Table 10
    use med::*;
    let bits = [
        SUPPORTS_CAPABILITIES,
        SUPPORTS_NETWORK_POLICY,
        SUPPORTS_LOCATION,
        SUPPORTS_POWER_PSE,
        SUPPORTS_POWER_PD,
        SUPPORTS_INVENTORY,
    ];
    assert_eq!(bits, [0x01, 0x02, 0x04, 0x08, 0x10, 0x20]);
}

#[test]
fn med10_2_3_network_policy() {
    // Figure 7: the application, then U, T, X, the VLAN (12 bits), the priority (3), the DSCP (6)
    let read = |bits: [u8; 3]| {
        let policy = org(MED, 2, &[1, bits[0], bits[1], bits[2]]);
        policy_of(&[med_caps(3, 4), policy], Application::Voice)
    };
    let dscp = |n| Dscp::new(n).unwrap();
    let priority = |n| VlanPriority::new(n).unwrap();
    for (vlan, p, d) in [(1, 0, 0), (100, 5, 46), (2730, 2, 21), (4094, 7, 63)] {
        let bits: u32 = 1 << 22 | vlan << 9 | p << 6 | d;
        let [_, a, b, c] = bits.to_be_bytes();
        let want = NetworkPolicy::Tagged {
            vlan: VlanId::new(vlan as u16).unwrap(),
            priority: priority(p as u8),
            dscp: dscp(d as u8),
        };
        assert_eq!(read([a, b, c]), Some(want));
        assert_eq!(read([a | 0x20, b, c]), Some(want), "X is ignored");
    }
    // VLAN 100, priority 5, DSCP 46, worked out by hand
    assert_eq!(
        read([0x40, 0xC9, 0x6E]),
        Some(NetworkPolicy::Tagged {
            vlan: VlanId::new(100).unwrap(),
            priority: priority(5),
            dscp: dscp(46)
        })
    );
    // Table 13: VLAN 0 is a tag with only a priority, and 4095 is reserved
    assert_eq!(
        read([0x40, 0x01, 0x6E]),
        Some(NetworkPolicy::PriorityTagged {
            priority: priority(5),
            dscp: dscp(46)
        })
    );
    assert_eq!(read([0x5F, 0xFF, 0x6E]), None);
    // 10.2.3.3: untagged, so the VLAN and the priority are ignored
    let untagged = NetworkPolicy::Untagged { dscp: dscp(46) };
    assert_eq!(read([0x00, 0xC9, 0x6E]), Some(untagged));
    assert_eq!(read([0x1F, 0xFF, 0xEE]), Some(untagged));
    // 10.2.3.2: unknown, so everything else is ignored
    for bits in [[0x80, 0, 0], [0xC0, 0xC9, 0x6E], [0xFF, 0xFF, 0xFF]] {
        assert_eq!(read(bits), Some(NetworkPolicy::Unknown));
    }
    assert_eq!((VlanPriority::new(8), Dscp::new(64)), (None, None));
}

#[test]
fn med10_2_3_1_each_application_has_its_own_policy() {
    let mut all = vec![med_caps(3, 4)];
    all.extend((1..=9u8).map(|n| org(MED, 2, &[n, 0, 0, n])));
    for (n, app) in (1..).zip(APPLICATIONS) {
        assert_eq!(app.number(), n);
        let dscp = Dscp::new(n).unwrap();
        let want = Some(NetworkPolicy::Untagged { dscp });
        assert_eq!(policy_of(&all, app), want);
        assert_eq!(policy_of(&all[..n as usize], app), None, "not listed");
    }
}

#[test]
fn med11_4_nothing_counts_before_the_capabilities_tlv() {
    let voice = org(MED, 2, &[1, 0, 0, 46]);
    let some = policy_of(&[med_caps(3, 4), voice.clone()], Application::Voice);
    assert!(some.is_some());
    for optional in [
        vec![voice.clone(), med_caps(3, 4)],
        vec![voice.clone()],
        vec![org(MED, 1, &[0, 3]), voice.clone()], // capabilities too short to count
        vec![med_caps(3, 4), org([0, 0x12, 0x0F], 2, &[1, 0, 0, 46])], // another organisation
        vec![med_caps(3, 4), org(MED, 2, &[1, 0, 0])], // too short
    ] {
        assert_eq!(policy_of(&optional, Application::Voice), None);
    }
    // other TLVs may come between, and octets after the fields are ignored
    let longer = org(MED, 2, &[1, 0, 0, 46, 9, 9]);
    let between = [med_caps(3, 4), tlv(5, b"switch"), longer];
    assert_eq!(policy_of(&between, Application::Voice), some);
    // a frame that is invalid as a whole, even because of something later in it, says nothing
    let bad = lldpdu(&[med_caps(3, 4), voice.clone(), ttl(9)]);
    let bad = Frame::new(&bad).unwrap();
    assert_eq!(bad.network_policy(Application::Voice), None);
    assert_eq!(bad.med_capabilities(), None);
    // and neither does a shutdown
    let stop = frame(&[chassis(), port(), ttl(0), med_caps(3, 4), voice, end()]);
    let stop = Frame::new(&stop).unwrap();
    assert_eq!(stop.network_policy(Application::Voice), None);
}

#[test]
fn med10_2_what_the_builder_sends() {
    use NetworkPolicy::*;
    let dscp = Dscp::new(46).unwrap();
    let priority = VlanPriority::new(5).unwrap();
    let vlan = VlanId::new(100).unwrap();
    let tagged = Tagged {
        vlan,
        priority,
        dscp,
    };
    let policies = [
        (Application::Voice, tagged),
        (
            Application::VoiceSignaling,
            PriorityTagged { priority, dscp },
        ),
        (Application::Voice, Unknown), // a second one for the same application: not sent
        (Application::StreamingVideo, Untagged { dscp }),
        (Application::VideoSignaling, Unknown),
    ];
    let f = built(|b| {
        mandatory(b);
        b.med(MedDevice::CommunicationEndpoint, policies);
    });
    let want = lldpdu(&[
        med_caps(3, 3),
        org(MED, 2, &[1, 0x40, 0xC9, 0x6E]),
        org(MED, 2, &[2, 0x40, 0x01, 0x6E]),
        org(MED, 2, &[7, 0x00, 0x00, 0x2E]),
        org(MED, 2, &[8, 0x80, 0x00, 0x00]),
    ]);
    let f = f.unwrap();
    assert_eq!(f[HEADER_LEN..], want[HEADER_LEN..]);
    let f = Frame::new(&f).unwrap();
    assert_eq!(f.network_policy(Application::Voice), Some(tagged));
    // class I may send only the capabilities
    let f = built(|b| {
        mandatory(b);
        b.med(MedDevice::Endpoint, []);
    });
    let mut want = lldpdu(&[med_caps(3, 1)]);
    want.resize(want.len().max(60), 0);
    assert_eq!(f.unwrap()[HEADER_LEN..], want[HEADER_LEN..]);
}
