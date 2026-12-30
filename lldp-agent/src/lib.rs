//! A `no_std` LLDP agent for one network port (IEEE Std 802.1AB-2016, Clause 9). It keeps a table
//! of neighbours and tells you when to send a frame. It doesn't allocate, and it has no clock or
//! network code of its own.
//!
//! [`lldp_wire`] reads and builds the frames. This crate decides what to do with each frame that
//! arrives, and when to send one. The caller does the rest:
//!
//! - pass each LLDP frame received to [`Agent::receive`];
//! - call [`Agent::poll`] on every pass of the main loop, or every few hundred milliseconds;
//! - when `poll` returns `true`, build a frame with [`lldp_wire::Builder`], using [`Config::ttl`]
//!   as its time to live, and send it;
//! - before stopping, send the frame that [`lldp_wire::Builder::shutdown`] writes, so that the
//!   neighbours forget this device at once.
//!
//! The caller also supplies the time, in milliseconds since some fixed moment. It must never go
//! backwards.
//!
//! LLDP frames are sent to a multicast address, [`lldp_wire::NEAREST_BRIDGE`]. Many Ethernet
//! controllers drop multicast frames unless told to accept them, so add this address to the
//! controller's filter.
//!
//! The [README](https://github.com/jkmassel/lldp/tree/main/lldp-agent) has a complete example.
//!
//! # What the agent does
//!
//! - **Neighbours** (9.1.5, 9.2.7.5): the table has one entry for each device heard, in the order
//!   first heard. A device is identified by its whole chassis ID and port ID (the standard's "MSAP
//!   identifier"). Each frame replaces what the device said before. An entry is deleted when its
//!   time to live runs out (an age-out), or at once when the device says it is stopping (a time to
//!   live of 0, 8.5.4).
//! - **Results**: [`Received`] says what each frame did. [`Agent::poll`] deletes old entries
//!   without telling you which: watch [`Stats::ageouts`], or look at [`Agent::neighbors`] again.
//! - **A full table** (9.1.4): the standard leaves the choice to the implementation. Here, a new
//!   device is not added, only counted ([`Stats::drops`]). The devices already in the table stay.
//!   Only `poll` deletes old entries, and they take up room until it does.
//! - **The link** (9.1.6, Figure 9-2): while it is down, entries stay until they age out. When it
//!   comes up, the devices heard before are deleted, the transmit credit is restored and a frame is
//!   due at once. [`Agent::poll`] sees this from the [`Link`] you pass. If the link can go down and
//!   come up between two polls, call [`Agent::link_up`].
//! - **Sending** (9.2.5, Figure 9-3): a frame is due
//!   - every 30 s (`msgTxInterval`);
//!   - at once when the caller's own information changes ([`Agent::local_changed`], 9.1.1 c));
//!   - four times, one second apart, when a new neighbour appears (a "fast start"). Another new
//!     neighbour during a fast start makes a frame due at once, but doesn't restart the count.
//!     LLDP-MED endpoints also do this when the link comes up: see
//!     [`Config::fast_start_on_link_up`].
//! - **The transmit credit** limits how often frames go out, so that information that keeps
//!   changing can't flood the link. Each frame uses one credit. There are at most five, and one is
//!   added each second.
//! - **Other destinations** (7.4 a)): the agent takes only frames sent to the nearest-bridge
//!   address. It ignores and counts LLDP frames sent anywhere else.
//! - **Only one direction** (9.2.5): with [`Config::mode`] the agent can only send or only
//!   receive.
//! - **Our own frames**: a loop in the network can send them back. The agent ignores them if you have
//!   called [`Agent::set_own_id`].
//! - **Counters**: [`Stats`] is modelled on the standard's MIB objects (`lldpV2Stats…`).
//!
//! # When a frame is due
//!
//! ```text
//! the link comes up  ─┐
//! local_changed()    ─┼─> at the next poll ──────────┐
//! a new neighbour    ─┘   (and 3 more, 1 s apart,    │
//!                          for a new neighbour)      ├─> link up and credit left? ─> poll() = true
//! 30 s since the last ───────────────────────────────┘   (credit: 5 at most, 1 more each second)
//! ```
//!
//! With no credit left, or the link down, the frame stays due and goes at the first poll that can
//! send it.
//!
//! # Where it differs from the standard
//!
//! - **`adminStatus` can't be `disabled`, or change while the agent runs.** [`Config::mode`] has the
//!   other three values. To stop, send the frame described above and stop polling. If you start again
//!   later, waiting for `reinitDelay` first is up to you.
//! - **Our own frames are ignored** once [`Agent::set_own_id`] is called. This rule is the
//!   crate's own.
//! - **There is no `tooManyNeighborsTimer`** (9.2.5.21): a device that was not added because the
//!   table was full is added the next time it is heard, if there is room by then.
//! - **Neighbours are compared by a hash** of their whole chassis and port IDs: see
//!   [`Neighbor::same_port`].
//! - **One agent handles one port, at the nearest-bridge address only.** The standard also has
//!   agents for two other group addresses.
//! - Clauses 10 and 11 (management objects, SNMP) and Clause 6 (IEEE 802.1X) are left out.
//!
//! # Memory
//!
//! An `Agent<N>` keeps up to `N` neighbours in a fixed array, so it can live in a `static` and its
//! memory use never changes. Each takes about 1.4 KB, because all its text is kept. An
//! `Agent<N, 64>` keeps at most 64 bytes of each ID, name and description, and takes about 430 bytes
//! for each: see [`Agent`].
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

// so that `cargo test` runs the README's example
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

pub use lldp_wire;
use lldp_wire::{ChassisId, MAX_TEXT_LEN, MsapId, Neighbor, PortId};

/// Whether the agent sends, receives or does both (`adminStatus`, 9.2.5). The standard's fourth
/// value, `disabled`, is not here: to stop, stop calling the agent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// Send and receive (`enabledRxTx`).
    #[default]
    SendAndReceive,
    /// Only send (`enabledTxOnly`). [`Agent::receive`] ignores every frame, so the table stays empty
    /// and there is no fast start.
    SendOnly,
    /// Only receive (`enabledRxOnly`). [`Agent::poll`] never returns `true`, but it still deletes old
    /// entries, so keep calling it.
    ReceiveOnly,
}

/// The standard's variables (9.2.5) that you can set, with their defaults as [`Config::DEFAULT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// `msgTxInterval`: seconds between frames (9.2.5.7).
    pub tx_interval_s: u32,
    /// `msgTxHold`: how many intervals a neighbour keeps our information for (9.2.5.6).
    pub tx_hold: u32,
    /// `msgFastTx`: seconds between frames of a fast start (9.2.5.5).
    pub fast_interval_s: u32,
    /// `txFastInit`: frames in a fast start (9.2.5.19).
    pub fast_count: u32,
    /// Also begin a fast start when the link comes up, without waiting for a neighbour. LLDP-MED
    /// requires this of a phone, a camera or another endpoint: it makes a switch send its network
    /// policy sooner if the first frame is lost. Off by default.
    pub fast_start_on_link_up: bool,
    /// `txCreditMax`: the most frames that may go out in a burst (9.2.5.17).
    pub credit_max: u32,
    /// `adminStatus`: whether to send, receive or both (9.2.5).
    pub mode: Mode,
}

impl Config {
    /// The standard's own defaults.
    pub const DEFAULT: Config = Config {
        tx_interval_s: lldp_wire::DEFAULT_TX_INTERVAL_S,
        tx_hold: 4,
        fast_interval_s: lldp_wire::FAST_TX_INTERVAL_S,
        fast_count: lldp_wire::FAST_TX_COUNT,
        fast_start_on_link_up: false,
        credit_max: lldp_wire::TX_CREDIT_MAX,
        mode: Mode::SendAndReceive,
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
    /// How many frames of a fast start to send when the link comes up.
    const fn fast_at_link_up(&self) -> u32 {
        if self.fast_start_on_link_up {
            self.fast_count
        } else {
            0
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config::DEFAULT
    }
}

/// One device in the table.
#[derive(Clone, Copy, Debug)]
pub struct Entry<const TEXT: usize = MAX_TEXT_LEN> {
    /// What its last frame said.
    pub neighbor: Neighbor<TEXT>,
    /// The VLAN its port was last said to be in, or `None` if it has never said. A frame without a
    /// Port VLAN ID TLV doesn't erase it, so a move to another VLAN is still seen afterwards.
    pub port_vlan: Option<u16>,
    /// When it was first heard, in the caller's milliseconds.
    pub first_heard_ms: u64,
    /// When the entry expires, in the caller's milliseconds. The next [`Agent::poll`] after this
    /// deletes it.
    pub expires_ms: u64,
}

/// The state of the link, for [`Agent::poll`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// The link is down. Before saying so, pass on the frames received before it went down: a device
    /// heard after this counts as heard on the new link. If only the send queue is full, use
    /// [`Link::Busy`].
    Down,
    /// The link is up, and a frame can be sent now.
    Up,
    /// The link is up, but a frame can't be sent now, because the send queue is full, for example.
    /// A frame that is due waits, and old neighbours are still deleted.
    Busy,
}

/// What [`Agent::receive`] did with a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Received {
    /// Not sent to the nearest-bridge group address (7.4 a)): ignored.
    NotForUs,
    /// Ignored, and not counted: the agent only sends ([`Mode::SendOnly`]).
    NotReceiving,
    /// Our own frame, sent back to us: ignored. See [`Agent::set_own_id`].
    OwnFrame,
    /// Refused by the standard's validation (9.2.7.7): the table is unchanged.
    Invalid(lldp_wire::Error),
    /// A new device, added to the table. A device heard before the link went down is new again when it
    /// is heard after a poll with [`Link::Down`].
    Inserted,
    /// A known device, and nothing in its [`Neighbor`] has changed except perhaps the time to
    /// live. Changes to what `Neighbor` doesn't keep, such as capabilities or link speed, are not
    /// noticed.
    Refreshed,
    /// A known device, and something in its [`Neighbor`] has changed.
    Updated {
        /// Its port is in another VLAN than the last one it gave. False if either is unknown.
        vlan_moved: bool,
    },
    /// A device said it is stopping (a TTL of 0).
    Shutdown {
        /// Whether it was in the table. If so, it has been deleted.
        known: bool,
    },
    /// A new device that was not added, because the table is full (9.1.4). Expired entries take up
    /// room until the next [`Agent::poll`].
    Dropped,
}

/// The agent's counters, modelled on the standard's MIB (`lldpV2StatsTxPortFramesTotal` and those
/// after it).
/// Each wraps at `u32::MAX`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Frames the caller was told to send.
    pub frames_out: u32,
    /// Frames sent to the nearest-bridge address that passed validation, our own included.
    pub frames_in: u32,
    /// Frames refused by validation.
    pub frames_in_errors: u32,
    /// Frames ignored because they were not sent to the nearest-bridge address.
    pub frames_not_for_us: u32,
    /// Devices added to the table.
    pub inserts: u32,
    /// Devices deleted because they said they were stopping.
    pub deletes: u32,
    /// Frames from new devices that were not added because the table was full.
    pub drops: u32,
    /// Devices deleted because their time to live ran out.
    pub ageouts: u32,
}

/// The agent for one port, keeping up to `N` neighbours, and at most `TEXT` bytes of each ID, name
/// and description.
///
/// By default it keeps all the text the standard allows, 255 bytes of each. An `Agent<8>` then takes
/// about 11 KB, and [`Agent::receive`] needs about 4.5 KB of stack. To save memory, give a smaller
/// limit: an `Agent<8, 64>` takes 3.4 KB, and 1.2 KB of stack. `TEXT` can be up to 255. Changes to the
/// text that is cut off are not noticed. Neighbours are still told apart, whatever the limit.
///
/// ```
/// use lldp_agent::{Agent, Config};
/// static ALL_TEXT: Agent<8> = Agent::new(Config::DEFAULT);
/// static SHORT_TEXT: Agent<8, 64> = Agent::new(Config::DEFAULT);
/// ```
pub struct Agent<const N: usize, const TEXT: usize = MAX_TEXT_LEN> {
    config: Config,
    table: [Option<Entry<TEXT>>; N], // entries first, in the order first heard, then `None`s
    stats: Stats,
    /// When the last frame went out. Not used while `now` is set, as it is until the first one.
    sent_ms: u64,
    /// Whether a frame is due at the next poll, whatever the interval: the link came up, the
    /// caller's information changed, or a fast start began.
    now: bool,
    fast: u32,            // frames of a fast start still to go
    credit: u32,          // frames that may go out right now
    credit_ms: u64,       // when the last credit was earned: the next comes one second later
    down_ms: Option<u64>, // when a poll first said the link was down, if it hasn't come up since
    own: Option<MsapId>,  // the chassis and port IDs in our own frames, if we were told
}

impl<const N: usize, const TEXT: usize> Agent<N, TEXT> {
    /// An agent with an empty table, and a frame due at the first poll.
    pub const fn new(config: Config) -> Self {
        const { assert!(TEXT <= MAX_TEXT_LEN) };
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
            sent_ms: 0,
            now: true,
            fast: config.fast_at_link_up(),
            credit: config.credit_max,
            credit_ms: 0,
            down_ms: None,
            own: None,
        }
    }

    /// Tell the agent which chassis ID and port ID you put in your own frames. It then ignores a
    /// frame with both of them, which is one of yours that a loop in the network or a loopback mode
    /// has sent back. Without this, such a frame adds your own device to the table.
    ///
    /// Call this once before the first frame arrives, and again if either ID changes. A frame from
    /// another port of the same device has another port ID, so it is still a neighbour.
    pub fn set_own_id(&mut self, chassis: ChassisId, port: PortId) {
        let own = MsapId::new(chassis, port);
        self.own = Some(own);
        while let Some(at) = self
            .table
            .iter()
            .position(|e| e.as_ref().is_some_and(|e| e.neighbor.msap_id() == own))
        {
            self.remove(at);
        }
    }

    /// The configuration given to [`Agent::new`].
    pub fn config(&self) -> &Config {
        &self.config
    }
    /// The counters so far.
    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// The devices in the table, in the order they were first heard.
    pub fn neighbors(&self) -> impl Iterator<Item = &Entry<TEXT>> {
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

    /// The link has come up (9.1.6). This clears the table, because the devices heard before may no
    /// longer be there. It also restores the transmit credit and makes a frame due at the next poll.
    ///
    /// [`Agent::poll`] does this when it is told [`Link::Down`] and then [`Link::Up`], except that it
    /// keeps the devices heard in between. Call this only if the link may go down and come up again
    /// between two polls, or if you would rather tell the agent yourself: then pass [`Link::Busy`]
    /// while the link is down. Call it before the next poll, and before passing on the frames received
    /// since.
    pub fn link_up(&mut self) {
        self.table = [None; N];
        self.fast = self.config.fast_at_link_up();
        (self.now, self.credit) = (true, self.config.credit_max);
        self.down_ms = None;
    }

    /// The link has come up after it was down from `down_ms`: do what [`Agent::link_up`] does, but
    /// keep the devices heard since then, because they are on the new link. A fast start for them is
    /// kept too.
    fn came_up(&mut self, down_ms: u64) {
        while let Some(at) = self.old_link_entry(down_ms) {
            self.remove(at);
        }
        if self.is_empty() || self.config.fast_start_on_link_up {
            self.fast = self.config.fast_at_link_up();
        }
        (self.now, self.credit) = (true, self.config.credit_max);
    }

    /// The place of a device from before the link went down, if there is one. When it was first heard
    /// tells: one that is heard again after that is taken out and added as new.
    fn old_link_entry(&self, down_ms: u64) -> Option<usize> {
        self.table
            .iter()
            .position(|e| e.as_ref().is_some_and(|e| e.first_heard_ms <= down_ms))
    }

    /// Call this when the caller's own information changes, such as its address or the link's
    /// speed. It makes a frame due at the next poll (9.1.1 c)).
    pub fn local_changed(&mut self) {
        self.now = true;
    }

    /// Process one received frame. `frame` is the whole Ethernet frame, starting at the
    /// destination address, without the frame check sequence. `now_ms` is the caller's clock.
    ///
    /// Pass only frames of type 0x88CC. Any other is reported as [`Received::Invalid`] and counted
    /// in [`Stats::frames_in_errors`].
    pub fn receive(&mut self, frame: &[u8], now_ms: u64) -> Received {
        if self.config.mode == Mode::SendOnly {
            return Received::NotReceiving;
        }
        let new = match lldp_wire::Frame::new(frame) {
            Ok(f) if f.destination() == lldp_wire::NEAREST_BRIDGE => Neighbor::from_frame_cut(&f),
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
        if self.own == Some(new.msap_id()) {
            return Received::OwnFrame;
        }
        let expires_ms = now_ms.saturating_add(u64::from(u32::from(new.ttl) * 1000));
        let mut at = self
            .table
            .iter()
            .position(|e| e.as_ref().is_some_and(|e| e.neighbor.same_port(&new)));
        // a frame that came after the link went down is from the new link: what was heard on the old
        // one says nothing about this device, and makes room for it
        if let Some(down_ms) = self.down_ms.filter(|ms| now_ms > *ms)
            && new.ttl != 0
        {
            let old = match at {
                Some(at) => {
                    let entry = self.table.get(at).and_then(Option::as_ref);
                    entry.filter(|e| e.first_heard_ms <= down_ms).map(|_| at)
                }
                None if self.len() == N => self.old_link_entry(down_ms),
                None => None,
            };
            if let Some(old) = old {
                self.remove(old);
                at = None;
            }
        }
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
                let vlan_moved = new.port_vlan.is_some()
                    && e.port_vlan.is_some()
                    && new.port_vlan != e.port_vlan;
                // compare everything except the time to live
                e.neighbor.ttl = new.ttl;
                let same = e.neighbor == new;
                e.port_vlan = new.port_vlan.or(e.port_vlan);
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
                    // a new neighbour is listening: tell it about us now, and a few more times
                    // (Figure 9-3: a fast start already running is not restarted)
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

    /// Delete the entries whose time to live has run out, and return whether to send a frame now.
    /// If this returns `true`, send one: the agent has already counted it as sent.
    ///
    /// This returns `true` only for [`Link::Up`], and never in [`Mode::ReceiveOnly`]. Otherwise a
    /// frame that is due stays due. When the link comes up after [`Link::Down`], the devices heard
    /// before it went down are deleted, the transmit credit is restored, and a frame is due at
    /// once.
    pub fn poll(&mut self, now_ms: u64, link: Link) -> bool {
        if link == Link::Down {
            if self.down_ms.is_none() {
                (self.down_ms, self.fast) = (Some(now_ms), 0);
            }
        } else if let Some(down_ms) = self.down_ms.take() {
            self.came_up(down_ms);
        }
        // delete the expired entries (9.2.7.5: rxInfoAge)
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
        // Add one credit for each second that has passed, up to the maximum. The time is cut to 32
        // bits (49 days), because a 64-bit division is slow and large on a small processor.
        let passed = u32::try_from(now_ms.saturating_sub(self.credit_ms)).unwrap_or(u32::MAX);
        if passed >= 1000 {
            let credit = self.credit.saturating_add(passed / 1000);
            self.credit = credit.min(self.config.credit_max);
            self.credit_ms = now_ms - u64::from(passed % 1000);
        }
        let interval_ms = u64::from(if self.fast > 0 {
            self.config.fast_interval_s
        } else {
            self.config.tx_interval_s
        }) * 1000;
        let due = self.now || now_ms.saturating_sub(self.sent_ms) >= interval_ms;
        let may_send = link == Link::Up && self.config.mode != Mode::ReceiveOnly;
        if !(due && may_send && self.credit > 0) {
            return false;
        }
        self.credit -= 1;
        self.fast = self.fast.saturating_sub(1);
        (self.sent_ms, self.now) = (now_ms, false);
        self.stats.frames_out = self.stats.frames_out.wrapping_add(1);
        true
    }

    /// Delete the entry at `at`. Those after it move up one place, which keeps them in the order
    /// first heard.
    fn remove(&mut self, at: usize) {
        let mut rest = self.table.get_mut(at..).unwrap_or_default();
        // one swap at a time, so that no entry is copied to the stack
        while let [here, next, ..] = rest {
            core::mem::swap(here, next);
            rest = rest.get_mut(1..).unwrap_or_default();
        }
        if let [last] = rest {
            *last = None;
        }
    }
}
