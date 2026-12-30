//! Read a received frame: which switch is this, and which of its ports?
//!
//!     cargo run -p lldp-wire --example parse
use lldp_wire::Neighbor;

fn main() {
    // On a device this comes from the Ethernet driver: the whole frame, without its checksum.
    let frame = received();

    match Neighbor::parse(&frame) {
        Ok(n) => {
            println!("switch: {}", printable(n.system_name.as_bytes()));
            println!("port:   {}", printable(n.port_id.as_bytes()));
            match n.port_vlan {
                Some(vlan) => println!("VLAN:   {vlan}"),
                None => println!("VLAN:   none, or it didn't say"),
            }
            assert_eq!(
                (n.port_id.as_bytes(), n.port_vlan),
                (&b"0/12"[..], Some(20))
            );
        }
        // Not LLDP, or broken in a way the standard says to refuse. Anyone on the network can send
        // such a frame, so don't panic: ignore it.
        Err(e) => println!("ignored: {e:?}"),
    }
}

/// Names are bytes, as sent: usually UTF-8, but not always. Anyone can send any name, so control
/// characters, which could change what a terminal shows, are escaped.
fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).escape_debug().to_string()
}

/// A stand-in for the driver: a frame such as a switch sends.
fn received() -> Vec<u8> {
    #[rustfmt::skip]
    let tlvs: [&[u8]; 6] = [
        &[0x02, 7, 4, 0x00, 0x00, 0x5E, 0x00, 0x53, 0x10], // chassis ID: a MAC address
        &[0x04, 5, 5, b'0', b'/', b'1', b'2'],             // port ID: an interface name
        &[0x06, 2, 0, 120],                                // time to live: 120 s
        &[0x0A, 8, b'S', b'W', b'I', b'T', b'C', b'H', b'-', b'1'], // system name
        &[0xFE, 6, 0x00, 0x80, 0xC2, 1, 0, 20],            // IEEE 802.1 Port VLAN ID: 20
        &[0, 0],                                           // end
    ];
    let mut frame = vec![0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E]; // to: the nearest bridge
    frame.extend([0x00, 0x00, 0x5E, 0x00, 0x53, 0x10]); // from: the switch
    frame.extend([0x88, 0xCC]); // LLDP
    frame.extend(tlvs.concat());
    frame
}
