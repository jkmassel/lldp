//! A device powered over its network cable asks the switch for more power, and waits for the answer.
//!
//!     cargo run -p lldp-agent --example poe
use lldp_agent::lldp_wire::{
    Builder, PdClass, PdPower, PdSource, PowerPriority, PowerValue, dot3, oui,
};
use lldp_agent::{Agent, Config, Link};

const MAC: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];
const SWITCH: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x10];

// in units of 0.1 W
const AT_FIRST: PowerValue = PowerValue::new(130).unwrap();
const WITH_HEATER: PowerValue = PowerValue::new(220).unwrap();

struct Camera {
    agent: Agent<2>,
    power: PdPower,
    heater_on: bool,
}

impl Camera {
    fn on_frame(&mut self, frame: &[u8], now_ms: u64) {
        self.agent.receive(frame, now_ms);
        let switch = self
            .agent
            .neighbors()
            .filter_map(|e| e.neighbor.power)
            .find(|p| p.power_type.is_pse());
        let Some(switch) = switch else { return };
        // the switch checks that we have seen what it allows, so send it back at once
        if self.power.allocated != switch.allocated {
            self.power.allocated = switch.allocated;
            self.agent.local_changed();
        }
        // drawing more before this could make the switch cut the power
        self.heater_on = self.power.requested == WITH_HEATER && switch.grants(WITH_HEATER);
    }

    fn ask(&mut self, power: PowerValue) {
        self.power.requested = power;
        self.agent.local_changed();
    }

    fn tick(&mut self, now_ms: u64) -> Option<Vec<u8>> {
        if !self.agent.poll(now_ms, Link::Up) {
            return None;
        }
        let mut buf = [0; 256];
        let len = Builder::new(&mut buf, MAC)
            .chassis_mac(MAC)
            .port_mac(MAC)
            .ttl(self.agent.config().ttl())
            .power_pd(&self.power)
            .finish()
            .ok()?;
        Some(buf[..len].to_vec())
    }
}

fn main() {
    let mut camera = Camera {
        agent: Agent::new(Config::DEFAULT),
        power: PdPower {
            class: PdClass::Type2Class4,
            source: PdSource::Pse,
            four_pair: false,
            priority: PowerPriority::Unknown,
            requested: AT_FIRST,
            allocated: AT_FIRST.get(),
        },
        heater_on: false,
    };
    camera.agent.receive(&switch_frame(130, 130), 0);
    camera.tick(0).expect("the first frame is due at once");

    camera.ask(WITH_HEATER);
    let request = camera.tick(1000).expect("the request is due at once");
    println!("asked:   {:02x?}", &request[request.len() - 42..]);
    assert!(!camera.heater_on);

    // the switch has seen the request, but hasn't decided yet
    camera.on_frame(&switch_frame(220, 130), 1100);
    assert!(!camera.heater_on);

    camera.on_frame(&switch_frame(220, 220), 1500);
    assert!(camera.heater_on);
    println!("granted: the heater is on");
    assert!(camera.tick(2000).is_some(), "the confirmation");
}

/// A stand-in for the switch: the request it has seen, and the power it allows. The builder has no
/// method for a device that supplies power, so this adds the bytes itself.
fn switch_frame(requested: u16, allocated: u16) -> Vec<u8> {
    let (r, a) = (requested.to_be_bytes(), allocated.to_be_bytes());
    // supplies power, supported and enabled; signal pairs; class 4; type 2 from its main supply
    let power = [0x07, 1, 5, 0x10, r[0], r[1], a[0], a[1]];
    let mut buf = [0; 128];
    let len = Builder::new(&mut buf, SWITCH)
        .chassis_mac(SWITCH)
        .port_mac(SWITCH)
        .ttl(120)
        .org(oui::IEEE_8023, dot3::POWER_VIA_MDI, &power)
        .finish()
        .expect("a short frame fits");
    buf[..len].to_vec()
}
