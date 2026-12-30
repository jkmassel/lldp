//! Walk a frame TLV by TLV, for what `Neighbor` leaves out: link speed, or a vendor's own TLVs.
//!
//!     cargo run -p lldp-wire --example tlvs
use lldp_wire::{AutoNeg, Builder, Error, Frame, MauType, OrgTlv, Tlv, VlanId, autoneg, pmd};

fn print_tlvs(bytes: &[u8]) -> Result<(), Error> {
    let frame = Frame::new(bytes)?;
    // `tlvs` checks only lengths; this checks the whole frame against the standard's rules
    let ttl = frame.validate()?;
    println!("from {:02x?}, good for {ttl} s", frame.source());

    for tlv in frame.tlvs() {
        // an optional TLV cut off by the end of the frame: the ones before it still count
        let Ok(tlv) = tlv else { break };
        match tlv.decode() {
            Ok(Tlv::SystemName(name)) => {
                // `{:?}` escapes control characters: anyone can send any name
                println!("name: {:?}", String::from_utf8_lossy(name));
            }
            Ok(Tlv::Org(org)) => match org.decode() {
                OrgTlv::PortVlanId(vlan) => println!("VLAN {vlan}"),
                OrgTlv::MacPhy {
                    autoneg: a,
                    mau_type,
                    ..
                } => {
                    let on = a & autoneg::ENABLED != 0;
                    println!("{mau_type:?}, auto-negotiation on: {on}");
                }
                // a TLV this crate doesn't know: its bytes are in `org.data`
                OrgTlv::Other => println!(
                    "{:02x?} subtype {}: {:02x?}",
                    org.oui, org.subtype, org.data
                ),
                other => println!("{other:?}"),
            },
            Ok(Tlv::End) => break,
            Ok(other) => println!("{other:?}"),
            // a management address of the wrong length: the standard says to ignore it and all
            // that follows
            Err(Error::BadLength(_)) => break,
            // any other bad TLV here is skipped, and the rest still count
            Err(e) => println!("skipped: {e:?}"),
        }
    }
    Ok(())
}

const VLAN: VlanId = VlanId::new(20).unwrap();

fn main() {
    let mac = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x10];
    let mut buf = [0; 256];
    let mut b = Builder::new(&mut buf, mac);
    b.chassis_mac(mac).port_mac(mac).ttl(120);
    b.system_name(b"SWITCH-1").port_vlan_id(VLAN);
    b.mac_phy(
        AutoNeg::Enabled,
        pmd::BASE_1000T_FULL,
        MauType::Base1000TFull,
    );
    b.org([0x00, 0x00, 0x5E], 1, b"a vendor's own");
    let len = b.finish().unwrap();
    print_tlvs(&buf[..len]).unwrap();
}
