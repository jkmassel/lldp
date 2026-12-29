//! An LLDP agent (IEEE Std 802.1AB-2016, Clause 9) for firmware: the neighbour table and the
//! timing of what is sent, with no `std`, no allocation, no clock and no network of its own.
//!
//! The frames themselves are [`lldp_wire`]'s: this crate decides what becomes of each one that
//! arrives and when one is due to go out. The caller owns everything else: it hands over each
//! LLDP frame it receives ([`Agent::receive`]), calls [`Agent::poll`] now and then (every pass of
//! a main loop, or every few hundred milliseconds), and, when that says a frame is due, builds
//! and sends its own announcement with [`lldp_wire::Builder`], with [`Config::ttl`] as its TTL.
//! Time is the caller's too: milliseconds since some fixed moment, never going backwards.
//!
//! What the agent does, by clause:
//!
//! - **The neighbour table** (9.1.5, 9.2.7.5): every device heard, by its MSAP identifier (its
//!   whole chassis ID and port ID), in the order first heard, each with its own time to live.
//!   Each frame replaces what a device said before. An entry is deleted when its time to live
//!   runs out with nothing heard (an age-out), and at once when the device says it is going away
//!   (a TTL of 0, 8.5.4). [`Received`] says which of these a frame was, so that the caller can
//!   act on a new device or a changed one.
//! - **Too many neighbours** (9.1.4): the standard leaves the choice to the implementation. A
//!   device heard with the table full of current entries is not taken in, and is counted
//!   ([`Stats::drops`]); the devices already known keep their places.
//! - **The link** (9.1.6, Figure 9-2): when the link goes down the entries stand until they age
//!   out. When it comes up ([`Agent::link_up`]) the table is cleared, the transmit credit is
//!   restored, and a frame goes out at once.
//! - **Sending** (9.2.5, Figure 9-3): every `msgTxInterval` (30 s); at once after a change of
//!   the caller's own information ([`Agent::local_changed`], 9.1.1 c)); and, when a new
//!   neighbour appears, a fast start of four frames a second apart, the first at once, not
//!   restarted by another neighbour appearing while one is under way. Never more than five frames
//!   in a burst, one more being earned each second, so a flapping address can't flood the link.
//! - **Frames that are not for the agent** (7.4 a)): only those sent to the nearest-bridge group
//!   address are taken in. Others with LLDP's type are passed over and counted.
//! - **Counters**: [`Stats`], after the standard's MIB objects (`lldpV2Stats…`).
//!
//! # When a frame is due
//!
//! ```text
//! link_up()          ─┐
//! local_changed()    ─┼─> at the next poll ──────────┐
//! a new neighbour    ─┘   (and 3 more, 1 s apart,    │
//!                          for a new neighbour)      ├─> link up and credit left? ─> poll() = true
//! 30 s since the last ───────────────────────────────┘   (credit: 5 at most, 1 more each second)
//! ```
//!
//! With no credit left, or the link down, the frame stays due and goes at the first poll that can.
//!
//! # Where it departs from the standard
//!
//! - **There is no `adminStatus`**: the agent always both sends and receives. To stop, send a
//!   frame with a time-to-live of 0 ([`Builder::ttl`](lldp_wire::Builder::ttl)) and stop polling;
//!   `reinitDelay`, the wait before starting again, is then yours to keep.
//! - **There is no `tooManyNeighborsTimer`** (9.2.5.21): a device dropped for want of room is
//!   taken in as soon as there is room.
//! - **Neighbours are told apart by a hash** of their whole chassis and port IDs: see
//!   [`Neighbor::same_port`].
//! - **One agent is one port, at the nearest-bridge address.** The standard's other two group
//!   addresses have agents of their own, which this crate doesn't do.
//! - Clauses 10 and 11 (management objects, SNMP) and Clause 6 (IEEE 802.1X) are left out.
//!
//! The agent is sized by its type, `Agent<N>` holding up to `N` neighbours, so it can live in a
//! `static` and costs the same at its busiest as at rest.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

// so that `cargo test` runs the README's example
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

pub use lldp_wire;
use lldp_wire::Neighbor;

/// The standard's timing variables (9.2.5), with their defaults as [`Config::DEFAULT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// `msgTxInterval`: seconds between frames (9.2.5.7).
    pub tx_interval_s: u32,
    /// `msgTxHold`: the multiple of the interval a neighbour keeps our information for (9.2.5.6).
    pub tx_hold: u32,
    /// `msgFastTx`: seconds between frames of a fast start (9.2.5.5).
    pub fast_interval_s: u32,
    /// `txFastInit`: frames in a fast start (9.2.5.19).
    pub fast_count: u32,
    /// `txCreditMax`: the most frames that may go out in a burst (9.2.5.17).
    pub credit_max: u32,
}

impl Config {
    /// The standard's own defaults.
    pub const DEFAULT: Config = Config {
        tx_interval_s: lldp_wire::DEFAULT_TX_INTERVAL_S,
        tx_hold: 4,
        fast_interval_s: lldp_wire::FAST_TX_INTERVAL_S,
        fast_count: lldp_wire::FAST_TX_COUNT,
        credit_max: lldp_wire::TX_CREDIT_MAX,
    };
    /// `txTTL` (9.2.5.22): the TTL to put in each frame sent, `msgTxInterval × msgTxHold + 1`
    /// seconds, at most 65535. 121 by default.
    pub fn ttl(&self) -> u16 {
        let s = self
            .tx_interval_s
            .saturating_mul(self.tx_hold)
            .saturating_add(1);
        u16::try_from(s).unwrap_or(u16::MAX)
    }
}

impl Default for Config {
    fn default() -> Self {
        Config::DEFAULT
    }
}

/// One device in the table.
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    /// What its last frame said.
    pub neighbor: Neighbor,
    /// The VLAN its port was last said to be in, or 0 if it has never said. A frame without a
    /// Port VLAN ID TLV doesn't erase it, so a move to another VLAN is still seen afterwards.
    pub port_vlan: u16,
    /// When it was first heard, in the caller's milliseconds.
    pub first_heard_ms: u64,
    /// When its information runs out, likewise.
    pub expires_ms: u64,
}

/// What became of a frame handed to [`Agent::receive`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Received {
    /// Not sent to the nearest-bridge group address (7.4 a)): passed over.
    NotForUs,
    /// Refused by the standard's validation (9.2.7.7): the table is as it was.
    Invalid(lldp_wire::Error),
    /// A device not in the table, taken in.
    Inserted,
    /// A device in the table, saying what it said before.
    Refreshed,
    /// A device in the table, saying something else.
    Updated {
        /// Its port says it is in a VLAN other than the one it last said (both known).
        vlan_moved: bool,
    },
    /// A device said it is going away (a TTL of 0).
    Shutdown {
        /// It was in the table, and has been deleted.
        known: bool,
    },
    /// A device not in the table, not taken in: the table is full of current entries (9.1.4).
    Dropped,
}

/// The agent's counters, after the standard's MIB (`lldpV2StatsTxPortFramesTotal` and on).
/// Each wraps at `u32::MAX`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Frames the caller was told to send.
    pub frames_out: u32,
    /// Frames taken in that passed validation.
    pub frames_in: u32,
    /// Frames refused by validation.
    pub frames_in_errors: u32,
    /// Frames passed over: not sent to the nearest-bridge address.
    pub frames_not_for_us: u32,
    /// Devices taken into the table.
    pub inserts: u32,
    /// Devices deleted because they said they were going away.
    pub deletes: u32,
    /// Devices not taken in, the table being full.
    pub drops: u32,
    /// Devices deleted because their time to live ran out.
    pub ageouts: u32,
}

/// The agent for one port, keeping up to `N` neighbours.
pub struct Agent<const N: usize> {
    config: Config,
    table: [Option<Entry>; N], // those there are first, in the order first heard; the rest none
    stats: Stats,
    /// When the last frame went out, if one has since the link came up.
    sent_ms: Option<u64>,
    /// A frame is to go out at the next poll whatever the interval: the link came up, the
    /// caller's information changed, or a fast start began.
    now: bool,
    fast: u32,     // frames of a fast start still to go
    credit: u32,   // frames that may go out right now
    credit_s: u64, // the second credit was last earned in
}

impl<const N: usize> Agent<N> {
    /// An agent with an empty table, and a frame due at the first poll.
    pub const fn new(config: Config) -> Self {
        Agent {
            config,
            table: [None; N],
            stats: Stats {
                frames_out: 0,
                frames_in: 0,
                frames_in_errors: 0,
                frames_not_for_us: 0,
                inserts: 0,
                deletes: 0,
                drops: 0,
                ageouts: 0,
            },
            sent_ms: None,
            now: true,
            fast: 0,
            credit: config.credit_max,
            credit_s: 0,
        }
    }

    /// The timing it was made with.
    pub fn config(&self) -> &Config {
        &self.config
    }
    /// What it has counted so far.
    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// The devices in the table, in the order they were first heard.
    pub fn neighbors(&self) -> impl Iterator<Item = &Entry> {
        self.table.iter().flatten()
    }
    /// How many devices are in the table.
    pub fn len(&self) -> usize {
        self.neighbors().count()
    }
    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.table.first().is_none_or(Option::is_none)
    }

    /// The link has come up (9.1.6): whoever was heard says nothing of who is there now, so the
    /// table is cleared; the transmit credit is restored, and a frame goes out at the next poll.
    pub fn link_up(&mut self) {
        self.table = [None; N];
        (self.sent_ms, self.now, self.fast, self.credit) = (None, true, 0, self.config.credit_max);
    }

    /// The caller's own information has changed (its address, say, or the link's speed): a frame
    /// goes out at the next poll, credit allowing (9.1.1 c)).
    pub fn local_changed(&mut self) {
        self.now = true;
    }

    /// Take in one received frame, whole, from its destination address on (the frame check
    /// sequence not included). `now_ms` is the caller's clock.
    pub fn receive(&mut self, frame: &[u8], now_ms: u64) -> Received {
        let new = match lldp_wire::Frame::new(frame) {
            Ok(f) if f.destination() == lldp_wire::NEAREST_BRIDGE => Neighbor::from_frame(&f),
            Ok(_) => {
                self.stats.frames_not_for_us = self.stats.frames_not_for_us.wrapping_add(1);
                return Received::NotForUs;
            }
            Err(e) => Err(e),
        };
        let new = match new {
            Ok(new) => new,
            Err(e) => {
                self.stats.frames_in_errors = self.stats.frames_in_errors.wrapping_add(1);
                return Received::Invalid(e);
            }
        };
        self.stats.frames_in = self.stats.frames_in.wrapping_add(1);
        let expires_ms = now_ms.saturating_add(u64::from(new.ttl) * 1000);
        let at = self
            .table
            .iter()
            .position(|e| e.is_some_and(|e| e.neighbor.same_port(&new)));
        match (at, new.ttl) {
            (Some(at), 0) => {
                self.remove(at);
                self.stats.deletes = self.stats.deletes.wrapping_add(1);
                Received::Shutdown { known: true }
            }
            (None, 0) => Received::Shutdown { known: false },
            (Some(at), _) => {
                let Some(Some(e)) = self.table.get_mut(at) else {
                    return Received::Refreshed;
                };
                let vlan_moved =
                    new.port_vlan != 0 && e.port_vlan != 0 && new.port_vlan != e.port_vlan;
                // the same, but for the time it is good for
                let mut was = e.neighbor;
                was.ttl = new.ttl;
                let same = was == new;
                if new.port_vlan != 0 {
                    e.port_vlan = new.port_vlan;
                }
                (e.neighbor, e.expires_ms) = (new, expires_ms);
                if same {
                    Received::Refreshed
                } else {
                    Received::Updated { vlan_moved }
                }
            }
            (None, _) => match self.table.iter_mut().find(|e| e.is_none()) {
                Some(place) => {
                    *place = Some(Entry {
                        neighbor: new,
                        port_vlan: new.port_vlan,
                        first_heard_ms: now_ms,
                        expires_ms,
                    });
                    self.stats.inserts = self.stats.inserts.wrapping_add(1);
                    // someone new is listening: tell them about us now, and a few times over
                    // (Figure 9-3: a fast start already under way is left to run its course)
                    if self.fast == 0 {
                        self.fast = self.config.fast_count;
                    }
                    self.now = true;
                    Received::Inserted
                }
                None => {
                    self.stats.drops = self.stats.drops.wrapping_add(1);
                    Received::Dropped
                }
            },
        }
    }

    /// Age the table, and say whether a frame of the caller's is to go out now: if it is, the
    /// caller sends one, and it is counted as sent. `link_up` is whether frames can go out at
    /// all; while they can't, none is due and none is counted.
    pub fn poll(&mut self, now_ms: u64, link_up: bool) -> bool {
        // those whose time is up are gone (9.2.7.5: rxInfoAge)
        let mut at = 0;
        while let Some(slot) = self.table.get(at) {
            match slot {
                Some(e) if now_ms >= e.expires_ms => {
                    self.remove(at);
                    self.stats.ageouts = self.stats.ageouts.wrapping_add(1);
                }
                _ => at += 1,
            }
        }
        // a frame earned for each second gone by, up to the most there may be
        let s = now_ms / 1000;
        if s > self.credit_s {
            let earned = u32::try_from(s - self.credit_s).unwrap_or(u32::MAX);
            (self.credit, self.credit_s) = (
                self.credit
                    .saturating_add(earned)
                    .min(self.config.credit_max),
                s,
            );
        }
        let interval_ms = u64::from(if self.fast > 0 {
            self.config.fast_interval_s
        } else {
            self.config.tx_interval_s
        }) * 1000;
        let due = self.now
            || self
                .sent_ms
                .is_none_or(|sent| now_ms.saturating_sub(sent) >= interval_ms);
        if !(due && link_up && self.credit > 0) {
            return false;
        }
        self.credit -= 1;
        self.fast = self.fast.saturating_sub(1);
        (self.sent_ms, self.now) = (Some(now_ms), false);
        self.stats.frames_out = self.stats.frames_out.wrapping_add(1);
        true
    }

    /// Take out the entry at `at`; those after it move up one, so the order stays the order heard.
    fn remove(&mut self, at: usize) {
        let mut moving = None;
        for place in self.table.iter_mut().skip(at).rev() {
            moving = core::mem::replace(place, moving);
        }
    }
}
