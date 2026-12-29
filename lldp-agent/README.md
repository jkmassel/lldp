# lldp-agent

An LLDP (IEEE 802.1AB) agent for firmware: the neighbour table, and the timing of what is sent.
No `std`, no allocation, no clock and no network of its own, and nothing in it can panic. The
frames are [`lldp-wire`](../lldp-wire)'s.

`lldp-wire` reads and writes LLDP frames. This crate is the rest of the protocol (802.1AB-2016,
Clause 9): which devices are on the link and for how long, and when a frame of yours is due.
You keep the network and the clock. You hand over each LLDP frame you receive, call `poll` now
and then, and send your own announcement when it says one is due.

```rust
use lldp_agent::{Agent, Config, Received};

// a plain value, `const`-constructible: in a static of your own, or wherever your state lives
let mut agent: Agent<8> = Agent::new(Config::DEFAULT);

fn on_frame(agent: &mut Agent<8>, frame: &[u8], now_ms: u64) {
    match agent.receive(frame, now_ms) {
        Received::Inserted => { /* someone new on the link */ }
        Received::Updated { vlan_moved: true } => { /* a port says it is in another VLAN */ }
        _ => {}
    }
}

fn every_pass(agent: &mut Agent<8>, now_ms: u64, link_up: bool) {
    if agent.poll(now_ms, link_up) {
        // build your announcement with lldp_wire::Builder, TTL agent.config().ttl(), and send it
    }
}
```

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
- `tooManyNeighborsTimer` (9.2.5.21): a device dropped for want of room is taken in as soon as
  there is room.

## Tests

`cargo test` runs `tests/agent.rs`: each rule above over frames assembled byte by byte and a
clock the test moves, named by clause where there is one. The frames themselves are tested in
`lldp-wire`, clause by clause.

## Licence

MIT or Apache-2.0, at your choice.
