//! Build the frame a device announces itself with, and the one it sends before it stops.
//!
//!     cargo run -p lldp-wire --example build
use lldp_wire::{
    Application, AutoNeg, Builder, ChassisId, DEFAULT_TTL_S, Dscp, Error, MauType, MedDevice,
    Neighbor, NetworkPolicy, PdClass, PdPower, PdSource, PortId, PowerPriority, PowerValue, VlanId,
    VlanPriority, pmd,
};

const MAC: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];

fn announcement(buf: &mut [u8]) -> Result<usize, Error> {
    let mut frame = Builder::new(buf, MAC);
    // These three first, in this order: the standard requires them. If the device has several
    // ports, give all of them the same chassis ID, and each its own port ID. With `lldp-agent`, the
    // time to live is `agent.config().ttl()`.
    frame.chassis_mac(MAC).port_mac(MAC).ttl(DEFAULT_TTL_S);
    // The rest is optional, in any order. Everyone on the link can read it, so leave out what they
    // shouldn't know. The address, speed and duplex are fixed here: a real device gives its current
    // ones.
    frame
        .system_name(b"unit-1")
        .system_description(b"Example sensor, version 1.2.3")
        .station_only()
        .management_ipv4([192, 0, 2, 53], 1) // 1: the number of this interface
        .mac_phy(
            AutoNeg::Enabled,
            pmd::BASE_100TX | pmd::BASE_100TX_FULL,
            MauType::Base100TxFull,
        )
        // only for a device powered over the cable
        .power_pd(&PdPower {
            class: PdClass::Type1Class3,
            source: PdSource::Pse,
            four_pair: false,
            priority: PowerPriority::Unknown,
            requested: PowerValue::new(65).expect("6.5 W is in range"),
            allocated: 130, // what the switch last allowed: 13.0 W
        });
    // the calls above return no errors: `finish` checks the frame, and reports a buffer that is
    // too small
    frame.finish()
}

/// The same device with a type 3 power circuit, when the switch is type 3 or 4: it asks for 51 W,
/// and has been allowed 25.5 W so far.
fn type3_request(buf: &mut [u8]) -> Result<usize, Error> {
    Builder::new(buf, MAC)
        .chassis_mac(MAC)
        .port_mac(MAC)
        .ttl(DEFAULT_TTL_S)
        .system_name(b"unit-1")
        .power_pd_extended(&PdPower {
            class: PdClass::Type3Class6,
            source: PdSource::Pse,
            four_pair: true,
            priority: PowerPriority::High,
            requested: PowerValue::new(510).expect("51 W is in range"),
            allocated: 255,
        })
        .finish()
}

/// What the same device sends if it plays audio or video: LLDP-MED, asking the switch which VLAN and
/// priorities to use. LLDP-MED requires the speed and duplex too.
fn policy_request(buf: &mut [u8]) -> Result<usize, Error> {
    Builder::new(buf, MAC)
        .chassis_mac(MAC)
        .port_mac(MAC)
        .ttl(DEFAULT_TTL_S)
        .system_name(b"unit-1")
        .mac_phy(
            AutoNeg::Enabled,
            pmd::BASE_100TX | pmd::BASE_100TX_FULL,
            MauType::Base100TxFull,
        )
        .med(
            MedDevice::MediaEndpoint,
            [
                (Application::StreamingVideo, NetworkPolicy::Unknown),
                // this one has been set
                (
                    Application::Voice,
                    NetworkPolicy::Tagged {
                        vlan: VlanId::new(100).expect("100 is a VLAN number"),
                        priority: VlanPriority::new(5).expect("5 is a priority"),
                        dscp: Dscp::new(46).expect("46 is a DSCP"),
                    },
                ),
            ],
        )
        .finish()
}

fn main() {
    let mut buf = [0; 256];
    let len = announcement(&mut buf).expect("fits, and follows the standard's rules");
    let frame = &buf[..len]; // hand this to the Ethernet driver
    println!("announcement: {frame:02x?}");
    assert_eq!(
        Neighbor::parse(frame).unwrap().management_ip,
        Some([192, 0, 2, 53])
    );

    let len = type3_request(&mut buf).expect("fits, and follows the standard's rules");
    println!("type3_request: {:02x?}", &buf[..len]);

    let len = policy_request(&mut buf).expect("fits, and follows the standard's rules");
    println!("policy_request: {:02x?}", &buf[..len]);

    // before the device stops: this tells the other end to forget it now. The IDs are the ones in
    // the announcement.
    let len = Builder::shutdown(&mut buf, MAC, ChassisId::Mac(MAC), PortId::Mac(MAC))
        .expect("fits, and follows the standard's rules");
    println!("shutdown: {:02x?}", &buf[..len]);

    // if the buffer is too small you get an error, never part of a frame
    assert_eq!(announcement(&mut [0; 40]), Err(Error::NoSpace));
}
