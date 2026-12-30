//! A phone is plugged in, and learns from the switch which VLAN and priorities to use for voice.
//!
//!     cargo run -p lldp-agent --example voice_vlan
use lldp_agent::lldp_wire::{
    Application, AutoNeg, Builder, Capability, Dscp, Frame, MauType, MedDevice, NetworkPolicy,
    Supported, VlanId, VlanPriority, pmd,
};
use lldp_agent::{Agent, Config, Link, Received};

const MAC: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];
const SWITCH: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x10];

struct Phone {
    agent: Agent<2>,
    /// How to send voice. The agent doesn't keep this.
    voice: NetworkPolicy,
}

impl Phone {
    fn on_frame(&mut self, frame: &[u8], now_ms: u64) {
        match self.agent.receive(frame, now_ms) {
            // The agent has checked these frames. It doesn't look at the policy, so `Refreshed` can
            // also bring a new one.
            Received::Inserted | Received::Updated { .. } | Received::Refreshed => {}
            _ => return,
        }
        let Ok(frame) = Frame::new(frame) else { return };
        // a computer behind the phone may send LLDP too: only a switch decides
        let sender = frame.med_capabilities().and_then(|c| c.device);
        if sender != Some(MedDevice::NetworkConnectivity) {
            return;
        }
        let policy = frame.network_policy(Application::Voice);
        let policy = policy.unwrap_or(NetworkPolicy::Unknown);
        if policy != self.voice {
            // here a real phone also sets up its VLAN interface, and gets an address in that VLAN
            self.voice = policy;
            self.agent.local_changed(); // tell the switch at once
        }
    }

    fn tick(&mut self, now_ms: u64, link: Link) -> Option<Vec<u8>> {
        if link == Link::Down {
            self.voice = NetworkPolicy::Unknown; // the next port may have another policy
        }
        if !self.agent.poll(now_ms, link) {
            return None;
        }
        let mut buf = [0; 256];
        let len = Builder::new(&mut buf, MAC)
            .chassis_mac(MAC)
            .port_mac(MAC)
            .ttl(self.agent.config().ttl())
            // LLDP-MED requires these two of a phone. The speed is fixed here: a real one gives its
            // current speed.
            .capabilities([Supported::Enabled(Capability::Telephone)])
            .mac_phy(
                AutoNeg::Enabled,
                pmd::BASE_100TX | pmd::BASE_100TX_FULL,
                MauType::Base100TxFull,
            )
            .med(
                MedDevice::CommunicationEndpoint,
                [(Application::Voice, self.voice)],
            )
            .finish()
            .ok()?;
        Some(buf[..len].to_vec())
    }
}

fn main() {
    let mut phone = Phone {
        agent: Agent::new(Config {
            fast_start_on_link_up: true, // LLDP-MED requires this of a phone
            ..Config::DEFAULT
        }),
        voice: NetworkPolicy::Unknown,
    };

    // A switch sends its policy only after it has heard an LLDP-MED device.
    let hello = phone.tick(0, Link::Up).expect("a frame is due at once");
    let hello = Frame::new(&hello).unwrap();
    assert!(hello.med_capabilities().is_some());
    println!("phone:  voice is {:?}", phone.voice);

    phone.on_frame(&switch_frame(), 100);
    println!("switch: voice is {:?}", phone.voice);
    let NetworkPolicy::Tagged { vlan, .. } = phone.voice else {
        panic!("the switch gave a VLAN");
    };
    assert_eq!(vlan.get(), 100);

    let answer = phone.tick(200, Link::Up).expect("it tells the switch");
    let answer = Frame::new(&answer).unwrap();
    assert_eq!(answer.network_policy(Application::Voice), Some(phone.voice));

    phone.tick(300, Link::Down);
    assert_eq!(phone.voice, NetworkPolicy::Unknown);
}

/// A stand-in for the switch.
fn switch_frame() -> Vec<u8> {
    let voice = NetworkPolicy::Tagged {
        vlan: VlanId::new(100).unwrap(),
        priority: VlanPriority::new(5).unwrap(),
        dscp: Dscp::new(46).unwrap(), // "expedited forwarding", the usual one for voice
    };
    let mut buf = [0; 128];
    let len = Builder::new(&mut buf, SWITCH)
        .chassis_mac(SWITCH)
        .port_mac(SWITCH)
        .ttl(120)
        .med(
            MedDevice::NetworkConnectivity,
            [(Application::Voice, voice)],
        )
        .finish()
        .expect("a short frame fits");
    buf[..len].to_vec()
}
