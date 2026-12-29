//! An agent in a device's main loop, connected to a simulated switch that also runs an agent.
//!
//!     cargo run -p lldp-agent --example main_loop
use lldp_agent::lldp_wire::Builder;
use lldp_agent::{Agent, Config, Received};

struct Device {
    mac: [u8; 6],
    name: &'static str,
    agent: Agent<8>, // room for 8 neighbours
}

impl Device {
    const fn new(mac: [u8; 6], name: &'static str) -> Self {
        Device {
            mac,
            name,
            agent: Agent::new(Config::DEFAULT),
        }
    }

    /// One pass of the main loop. Takes the received frame, if any, and returns the frame to send,
    /// if one is due.
    fn step(&mut self, received: Option<&[u8]>, now_ms: u64) -> Option<Vec<u8>> {
        if let Some(frame) = received
            && self.agent.receive(frame, now_ms) == Received::Inserted
        {
            println!("{now_ms:>5} ms  {}: a new neighbour", self.name);
        }
        // true = send one now; the agent has already counted it as sent
        if !self.agent.poll(now_ms, true) {
            return None;
        }
        println!("{now_ms:>5} ms  {}: announces itself", self.name);
        let mut buf = [0; 256];
        let len = Builder::new(&mut buf, self.mac)
            .chassis_mac(self.mac)
            .port_mac(self.mac)
            .ttl(self.agent.config().ttl())
            .system_name(self.name.as_bytes())
            .finish()
            .expect("a short frame fits");
        Some(buf[..len].to_vec())
    }
}

fn main() {
    let mut unit = Device::new([0x00, 0x00, 0x5E, 0x00, 0x53, 0x01], "unit-1");
    let mut switch = Device::new([0x00, 0x00, 0x5E, 0x00, 0x53, 0x10], "SWITCH-1");

    // 40 seconds with a cable between them, one pass every 100 ms
    let mut to_unit = None;
    for now_ms in (0..40_000).step_by(100) {
        let to_switch = unit.step(to_unit.as_deref(), now_ms);
        to_unit = switch.step(to_switch.as_deref(), now_ms);
    }
    let heard = unit.agent.neighbors().next().expect("the switch").neighbor;
    assert_eq!(heard.system_name.as_bytes(), b"SWITCH-1");

    // pull the cable: the neighbour is deleted when its time to live runs out
    let later = 40_000 + 121_000;
    unit.agent.poll(later, false);
    assert!(unit.agent.is_empty());

    // plug it in again: tell the agent, and a frame is due at once
    unit.agent.link_up();
    assert!(unit.step(None, later + 100).is_some());
    println!("counters: {:?}", unit.agent.stats());
}
