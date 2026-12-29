# lldp-agent

An LLDP (IEEE 802.1AB) agent for firmware: the neighbour table, and the timing of what is sent.
No `std`, no allocation, no clock and no network of its own, and nothing in it can panic. The
frames are [`lldp-wire`](https://github.com/jkmassel/lldp/tree/main/lldp-wire)'s.

`lldp-wire` reads and writes LLDP frames. This crate is the rest of the protocol (802.1AB-2016,
Clause 9): which devices are on the link and for how long, and when a frame of yours is due.
You keep the network and the clock. You hand over each LLDP frame you receive, call `poll` now
and then, and send your own announcement when it says one is due.

## Example

```rust
use lldp_agent::{Agent, Config, Received};
use lldp_agent::lldp_wire::Builder;

const MAC: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];

/// Call this for each Ethernet frame received with type 0x88CC.
fn on_frame(agent: &mut Agent<8>, frame: &[u8], now_ms: u64) {
    match agent.receive(frame, now_ms) {
        Received::Inserted => { /* someone new on the link */ }
        Received::Updated { vlan_moved: true } => { /* a port says it is in another VLAN */ }
        _ => {}
    }
}

/// Call this on every pass of the main loop, or every few hundred milliseconds.
fn on_tick(agent: &mut Agent<8>, now_ms: u64, link_up: bool, send: impl FnOnce(&[u8])) {
    if agent.poll(now_ms, link_up) {
        let mut buf = [0; 256];
        let mut frame = Builder::new(&mut buf, MAC);
        frame.chassis_mac(MAC).port_mac(MAC).ttl(agent.config().ttl());
        frame.system_name(b"unit-1").station_only().management_ipv4([192, 0, 2, 53], 1);
        if let Ok(len) = frame.finish() {
            send(&buf[..len]);
        }
    }
}

// room for 8 neighbours; `new` is const, so this can be a static
let mut agent: Agent<8> = Agent::new(Config::DEFAULT);

// the first frame is due as soon as the link is up
let mut sent = Vec::new();
on_tick(&mut agent, 0, true, |frame| sent = frame.to_vec());
assert!(!sent.is_empty());

// and this is what the other end makes of it
let mut other: Agent<8> = Agent::new(Config::DEFAULT);
on_frame(&mut other, &sent, 0);
assert_eq!(other.neighbors().next().unwrap().neighbor.system_name.as_bytes(), b"unit-1");
```

[`examples/main_loop.rs`](https://github.com/jkmassel/lldp/blob/main/lldp-agent/examples/main_loop.rs)
runs two agents against each other for 40 seconds of pretend time. If your IP stack is smoltcp, see
[`examples/smoltcp`](https://github.com/jkmassel/lldp/blob/main/examples/smoltcp/src/lib.rs):
smoltcp drops LLDP frames, and that shows how to get them to the agent first.

## What it does

- **The neighbour table** (9.1.5, 9.2.7.5): every device heard, by its MSAP identifier (its
  whole chassis ID and port ID), in the order first heard, each with its own time to live. Each
  frame replaces what the device said before. An entry is deleted when its time to live runs out
  (an age-out), and at once when the device says it is going away (a TTL of 0).
- **Too many neighbours** (9.1.4, where the standard leaves the choice to the implementation):
  a device heard with the table full is not taken in, and is counted. The devices already known
  keep their places.
- **The link** (9.1.6): while it is down the entries stand until they age out. When it comes up
  (`link_up`) the table is cleared, the transmit credit restored, and a frame goes out at once.
- **Sending** (9.2.5, Figure 9-3): every 30 s; at once after a change of your own information
  (`local_changed`); a fast start of four frames a second apart when a new neighbour appears,
  not restarted by another appearing while one is under way; and never more than five frames in
  a burst, one more earned each second.
- **Frames not for the agent** (7.4): only frames sent to the nearest-bridge group address are
  taken in.
- **What each frame did** (`Received`) and **counters** (`Stats`, after the standard's
  `lldpV2Stats…` MIB objects), so you can act on a new or changed neighbour and report the rest.

An `Agent<N>` holds at most `N` neighbours, in a fixed array: it can live in a `static`, and
costs the same at its busiest as at rest. Time is milliseconds as a `u64`, from any fixed moment.

## What it doesn't do

- Clauses 10 and 11 (the management objects and the SNMP MIB), and 6 (802.1X).
- More than one port, or the other group addresses' agents: one `Agent` is one port's
  nearest-bridge agent. Run one for each.
- `adminStatus`: the agent always sends and receives. To stop, send a frame with a TTL of 0 and
  stop polling.
- `tooManyNeighborsTimer` (9.2.5.21): a device dropped for want of room is taken in as soon as
  there is room.

## Tests

`cargo test` runs `tests/agent.rs`: each rule above over frames assembled byte by byte and a
clock the test moves, named by clause where there is one. The frames themselves are tested in
`lldp-wire`, clause by clause.

## Licence

MIT or Apache-2.0, at your choice.
