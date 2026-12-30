//! smoltcp and the agent on a loopback device, so the neighbour the unit hears is itself.
//!
//!     cargo run -p example-smoltcp
use example_smoltcp::Tap;
use lldp_agent::lldp_wire::Builder;
use lldp_agent::{Agent, Config};
use smoltcp::iface::{self, Interface, SocketSet};
use smoltcp::phy::{Loopback, Medium};
use smoltcp::time::Instant;
use smoltcp::wire::EthernetAddress;

const MAC: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];

fn announcement(buf: &mut [u8], ttl: u16) -> Option<usize> {
    Builder::new(buf, MAC)
        .chassis_mac(MAC)
        .port_mac(MAC)
        .ttl(ttl)
        .system_name(b"unit-1")
        .finish()
        .ok()
}

fn main() {
    // Keep at most 64 bytes of each name. No `set_own_id` here, because the agent would then ignore the
    // frames that the loopback device returns: a real device should call it.
    let mut device: Tap<_, 8, 64> = Tap {
        device: Loopback::new(Medium::Ethernet),
        agent: Agent::new(Config::DEFAULT),
    };
    let config = iface::Config::new(EthernetAddress(MAC).into());
    let mut iface = Interface::new(config, &mut device, Instant::ZERO);
    let mut sockets = SocketSet::new(vec![]);

    for ms in (0..1000).step_by(10) {
        let now = Instant::from_millis(ms);
        iface.poll(now, &mut device, &mut sockets);
        device.poll_lldp(now, true, announcement);
    }

    for entry in device.agent.neighbors() {
        println!(
            "heard {:?}",
            String::from_utf8_lossy(entry.neighbor.system_name.as_bytes())
        );
    }
    assert_eq!(device.agent.len(), 1);
}
