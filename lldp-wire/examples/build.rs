//! Build the frame a small device announces itself with.
//!
//!     cargo run -p lldp-wire --example build
use lldp_wire::{Builder, DEFAULT_TTL_S, Error, MauType, Neighbor, pmd};

const MAC: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];

fn announcement(buf: &mut [u8]) -> Result<usize, Error> {
    let mut frame = Builder::new(buf, MAC);
    // these three first, in this order: the standard requires them
    frame.chassis_mac(MAC).port_mac(MAC).ttl(DEFAULT_TTL_S);
    // the rest is optional, in any order
    frame
        .system_name(b"unit-1")
        .system_description(b"Example sensor, firmware 1.2.3")
        .station_only()
        .management_ipv4([192, 0, 2, 53], 1)
        .mac_phy(
            true,
            true,
            pmd::BASE_100TX | pmd::BASE_100TX_FULL,
            MauType::Base100TxFull,
        );
    // `finish` reports anything that went wrong on the way, a full buffer included
    frame.finish()
}

fn main() {
    let mut buf = [0; 256];
    let len = announcement(&mut buf).expect("fits, and follows the standard's rules");
    let frame = &buf[..len]; // hand this to the Ethernet driver
    println!("{len} bytes: {frame:02x?}");

    // too little room is an error, never a cut frame
    assert_eq!(announcement(&mut [0; 40]), Err(Error::NoSpace));
    assert_eq!(
        Neighbor::parse(frame).unwrap().management_ip,
        [192, 0, 2, 53]
    );
}
