//! An agent in a device's main loop, connected to a simulated switch that also runs an agent.
//!
//!     cargo run -p lldp-agent --example main_loop
use lldp_agent::lldp_wire::{Builder, ChassisId, PortId};
use lldp_agent::{Agent, Config, Link, Received};

struct Device {
    mac: [u8; 6],
    name: &'static str,
    // Room for 8 neighbours. This takes 11 KB, so on a microcontroller put the device in a static,
    // not on the stack. `Agent<8, 64>` keeps less text and takes 3.4 KB.
    agent: Agent<8>,
}

impl Device {
    fn new(mac: [u8; 6], name: &'static str) -> Self {
        let mut agent = Agent::new(Config::DEFAULT);
        // the IDs in our own frames, so that a loop in the network doesn't make us our own neighbour
        agent.set_own_id(ChassisId::Mac(mac), PortId::Mac(mac));
        Device { mac, name, agent }
    }

    /// Call this for each LLDP frame received. If several are waiting, pass them all before `tick`.
    fn on_frame(&mut self, frame: &[u8], now_ms: u64) {
        match self.agent.receive(frame, now_ms) {
            Received::Inserted => println!("{now_ms:>6} ms  {}: a new neighbour", self.name),
            Received::Shutdown { known: true } => {
                println!("{now_ms:>6} ms  {}: a neighbour stopped", self.name);
            }
            // the table is too small for this link
            Received::Dropped => println!("{now_ms:>6} ms  {}: no room", self.name),
            _ => {}
        }
    }

    /// Call this on every pass of the main loop. If the link is up but the driver has no room for a
    /// frame, pass `Link::Busy`: the frame then waits. After `Link::Up`, `send` must be able to send,
    /// because the agent has already counted the frame as sent.
    fn tick(&mut self, now_ms: u64, link: Link, send: impl FnOnce(&[u8])) {
        if !self.agent.poll(now_ms, link) {
            return;
        }
        // This runs only when a frame is due, usually every 30 seconds. Building it each time needs
        // no memory in between, and the frame always has the current name. If nothing in it ever
        // changes, you can build it once and keep it.
        let mut buf = [0; 256];
        let built = Builder::new(&mut buf, self.mac)
            .chassis_mac(self.mac)
            .port_mac(self.mac)
            .ttl(self.agent.config().ttl())
            .system_name(self.name.as_bytes())
            .finish();
        match built {
            Ok(len) => {
                println!("{now_ms:>6} ms  {}: announces itself", self.name);
                send(&buf[..len]);
            }
            // such as a name too long for the buffer: no reason to stop the whole device
            Err(e) => println!(
                "{now_ms:>6} ms  {}: can't announce itself: {e:?}",
                self.name
            ),
        }
    }

    /// Without `local_changed`, the neighbours would hear of the new name up to 30 seconds later.
    fn rename(&mut self, name: &'static str) {
        self.name = name;
        self.agent.local_changed();
    }

    /// Call this once before the device stops, and don't call `tick` after it.
    fn stop(&self, send: impl FnOnce(&[u8])) {
        let (chassis, port) = (ChassisId::Mac(self.mac), PortId::Mac(self.mac));
        let mut buf = [0; 60];
        if let Ok(len) = Builder::shutdown(&mut buf, self.mac, chassis, port) {
            send(&buf[..len]);
        }
    }
}

/// Run both devices, one pass every 100 ms, with a cable between them.
fn run(unit: &mut Device, switch: &mut Device, times: std::ops::Range<u64>) {
    for now_ms in times.step_by(100) {
        unit.tick(now_ms, Link::Up, |frame| switch.on_frame(frame, now_ms));
        switch.tick(now_ms, Link::Up, |frame| unit.on_frame(frame, now_ms));
    }
}

/// The name of the first neighbour in the table.
fn heard(device: &Device) -> Option<&[u8]> {
    let entry = device.agent.neighbors().next()?;
    Some(entry.neighbor.system_name.as_bytes())
}

fn main() {
    let mut unit = Device::new([0x00, 0x00, 0x5E, 0x00, 0x53, 0x01], "unit-1");
    let mut switch = Device::new([0x00, 0x00, 0x5E, 0x00, 0x53, 0x10], "SWITCH-1");

    run(&mut unit, &mut switch, 0..40_000);
    assert_eq!(heard(&unit), Some(&b"SWITCH-1"[..]));
    assert_eq!(heard(&switch), Some(&b"unit-1"[..]));

    // the switch hears the new name at once
    unit.rename("unit-1-lab");
    run(&mut unit, &mut switch, 40_000..40_100);
    assert_eq!(heard(&switch), Some(&b"unit-1-lab"[..]));

    // pull the cable: the unit keeps the switch until its time to live, 121 seconds, runs out
    for now_ms in (40_100..170_000).step_by(100) {
        unit.tick(now_ms, Link::Down, |_| unreachable!("the link is down"));
    }
    assert!(unit.agent.is_empty());

    // plug it in again: a frame is due at once
    run(&mut unit, &mut switch, 170_000..180_000);
    assert_eq!(heard(&unit), Some(&b"SWITCH-1"[..]));

    // the unit stops, and the switch forgets it without waiting
    unit.stop(|frame| switch.on_frame(frame, 180_000));
    assert!(switch.agent.is_empty());
    println!("counters: {:?}", unit.agent.stats());
}
