# lldp-agent

A `no_std` LLDP (IEEE 802.1AB) agent for one network port. It keeps a table of the devices at the
other end of the cable, and tells you when to send a frame about your own device. It doesn't
allocate or panic.

Use it in a device that should show up by name in the switch's list of neighbours, or that needs to
know what it is plugged into: a sensor, a camera, a phone, an access point, a server, a router.

You supply the network and the clock. Pass the agent each LLDP frame you receive, call `poll`
regularly, and send a frame when `poll` returns `true`.
[`lldp-wire`](https://github.com/jkmassel/lldp/tree/main/lldp-wire) reads and builds the frames. To
read a frame now and then, you only need that crate.

LLDP frames are sent to the multicast address `01:80:C2:00:00:0E`. Many Ethernet controllers drop
multicast frames unless told to accept them, so add this address (`lldp_wire::NEAREST_BRIDGE`) to
the controller's filter.

## Example

```rust
use lldp_agent::{Agent, Config, Link, Received};
use lldp_agent::lldp_wire::{Builder, ChassisId, PortId};

const MAC: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];

/// Call this for each Ethernet frame received with type 0x88CC.
fn on_frame(agent: &mut Agent<8>, frame: &[u8], now_ms: u64) {
    match agent.receive(frame, now_ms) {
        Received::Inserted => { /* a new device on the link */ }
        Received::Updated { vlan_moved: true } => { /* a port says it is in another VLAN */ }
        _ => {}
    }
}

/// Call this on every pass of the main loop, or every few hundred milliseconds. Keep calling it
/// with `Link::Down` while the link is down: old neighbours are removed, and the agent starts again
/// when the link comes up. If only the send queue is full, use `Link::Busy`.
fn on_tick(agent: &mut Agent<8>, now_ms: u64, link: Link, send: impl FnOnce(&[u8])) {
    if agent.poll(now_ms, link) {
        let mut buf = [0; 256];
        let mut frame = Builder::new(&mut buf, MAC);
        frame.chassis_mac(MAC).port_mac(MAC).ttl(agent.config().ttl());
        frame.system_name(b"unit-1").station_only().management_ipv4([192, 0, 2, 53], 1);
        if let Ok(len) = frame.finish() {
            send(&buf[..len]);
        }
    }
}

/// Call this once before you stop, then stop calling `on_tick`. The frame tells the other end to
/// forget this device now.
fn on_stop(send: impl FnOnce(&[u8])) {
    let mut buf = [0; 60];
    if let Ok(len) = Builder::shutdown(&mut buf, MAC, ChassisId::Mac(MAC), PortId::Mac(MAC)) {
        send(&buf[..len]);
    }
}

// room for 8 neighbours; `new` is const, so this can be a static
let mut agent: Agent<8> = Agent::new(Config::DEFAULT);
agent.set_own_id(ChassisId::Mac(MAC), PortId::Mac(MAC)); // the IDs `on_tick` sends
let mut sent = Vec::new();
on_tick(&mut agent, 0, Link::Up, |frame| sent = frame.to_vec());

// a loop in the network sends it back: it is not a neighbour
on_frame(&mut agent, &sent, 0);
assert!(agent.is_empty());

// the device at the other end hears it, and then hears it stop
let mut other: Agent<8> = Agent::new(Config::DEFAULT);
on_frame(&mut other, &sent, 0);
assert_eq!(other.neighbors().next().unwrap().neighbor.system_name.as_bytes(), b"unit-1");
on_stop(|frame| sent = frame.to_vec());
on_frame(&mut other, &sent, 1000);
assert!(other.is_empty());
```

[`examples/main_loop.rs`](https://github.com/jkmassel/lldp/blob/main/lldp-agent/examples/main_loop.rs)
connects two agents for 40 seconds of simulated time. If your IP stack is smoltcp, see
[`examples/smoltcp`](https://github.com/jkmassel/lldp/blob/main/examples/smoltcp/src/lib.rs):
smoltcp drops LLDP frames, and the example shows how to pass them to the agent first.

## What it does

- **Neighbours**: the table has one entry for each device, known by its chassis ID and port ID
  together. An entry goes when the device says it is stopping, or when it hasn't been heard for the
  time it gave in its last frame. When the table is full, new devices are not added, only counted.
- **Sending**: a frame is due every 30 seconds, and at once when you call `local_changed` because
  your own information changed. When a new neighbour appears, four are due, one second apart. At
  most five frames can go out in a burst; after that, one more each second.
- **The link**: when it comes up again, the agent forgets the neighbours it heard before it went
  down, and a frame is due at once. It learns this from what you pass to `poll`. If the link can go
  down and come up between two polls, call `link_up` as well.
- **One direction**: set `mode` in `Config` to only send or only receive.
- **Your own frames**: a loop in the network can send them back to you. Call `set_own_id` with your
  chassis ID and port ID, and the agent ignores them.
- **Results**: `receive` returns what each frame did, and `stats` returns counters.

## Memory

An `Agent<N>` keeps its `N` neighbours in a fixed array, with all the text they send: up to 255 bytes
for each ID, name and description. You can set a lower limit when you compile, as a second number:

| | RAM | Stack for `receive` (Cortex-M0) |
| --- | --- | --- |
| `Agent<8>`: all text | 11 KB | about 4.5 KB |
| `Agent<8, 64>`: at most 64 bytes of each | 3.4 KB | about 1.2 KB |

Longer text is cut, and a change to the part that is cut off is not noticed. Neighbours are still told
apart by their whole IDs. A MAC address written as text needs 17 bytes.

## What it doesn't do

- It handles one port. Use one `Agent` for each port.
- It has no SNMP MIB and doesn't work with IEEE 802.1X.

The crate documentation explains each of these with the clause of the standard, and lists where the
agent differs from it.

## Licence

MIT or Apache-2.0, at your choice.
