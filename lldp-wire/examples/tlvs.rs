//! Walk a frame TLV by TLV, for what `Neighbor` leaves out: PoE, link speed, a vendor's own TLVs.
//!
//!     cargo run -p lldp-wire --example tlvs
use lldp_wire::{Builder, Error, Frame, MauType, OrgTlv, Tlv, autoneg};

fn print_tlvs(bytes: &[u8]) -> Result<(), Error> {
    let frame = Frame::new(bytes)?;
    // `tlvs` checks nothing but lengths; this applies the standard's rules to the whole frame
    let ttl = frame.validate()?;
    println!("from {:02x?}, good for {ttl} s", frame.source());

    for tlv in frame.tlvs() {
        match tlv?.decode() {
            Ok(Tlv::SystemName(name)) => println!("name: {}", String::from_utf8_lossy(name)),
            Ok(Tlv::Org(org)) => match org.decode() {
                OrgTlv::PortVlanId(vlan) => println!("VLAN {vlan}"),
                OrgTlv::MacPhy {
                    autoneg: a,
                    mau_type,
                    ..
                } => {
                    println!("{mau_type:?}, negotiated: {}", a & autoneg::ENABLED != 0)
                }
                // one this crate doesn't know comes back whole
                OrgTlv::Other => println!(
                    "{:02x?} subtype {}: {:02x?}",
                    org.oui, org.subtype, org.data
                ),
                other => println!("{other:?}"),
            },
            Ok(Tlv::End) => break,
            Ok(other) => println!("{other:?}"),
            // one bad TLV doesn't spoil the rest
            Err(e) => println!("skipped: {e:?}"),
        }
    }
    Ok(())
}

fn main() {
    let mac = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x10];
    let mut buf = [0; 256];
    let mut b = Builder::new(&mut buf, mac);
    b.chassis_mac(mac).port_mac(mac).ttl(120);
    b.system_name(b"SWITCH-1").port_vlan_id(20);
    b.mac_phy(true, true, 0, MauType::Base1000TFull);
    b.org([0x00, 0x00, 0x5E], 1, b"a vendor's own");
    let len = b.finish().unwrap();
    print_tlvs(&buf[..len]).unwrap();
}
