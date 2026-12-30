//! `lldp-agent` beside the [smoltcp](https://docs.rs/smoltcp) IP stack, on one Ethernet device.
//!
//! smoltcp drops frames that are neither IP nor ARP, and has no socket for them. So [`Tap`] sits
//! between smoltcp and the device, and shows the agent each LLDP frame that arrives. It is small:
//! copy it into your project and change it as you need.
//!
//! Many Ethernet controllers drop multicast frames unless told to accept them. Add
//! [`NEAREST_BRIDGE`](lldp_agent::lldp_wire::NEAREST_BRIDGE) to the controller's filter. If the
//! link can go down and come up between two calls of [`Tap::poll_lldp`], also call
//! [`Agent::link_up`].
//!
//! Call [`Agent::set_own_id`] with the IDs in your frames, and [`Agent::local_changed`] when what you
//! announce changes, such as when DHCP gives you an address.
use lldp_agent::lldp_wire::{ETHERTYPE, MAX_TEXT_LEN};
use lldp_agent::{Agent, Link};
use smoltcp::phy::{Device, DeviceCapabilities, PacketMeta, RxToken, TxToken};
use smoltcp::time::Instant;

/// Wraps a device and shows the agent each LLDP frame it receives. Every frame, LLDP included,
/// still goes on to smoltcp unchanged. `N` and `TEXT` are the agent's: how many neighbours to keep,
/// and how much of their text.
pub struct Tap<D, const N: usize, const TEXT: usize = MAX_TEXT_LEN> {
    /// The device itself.
    pub device: D,
    /// The agent on this port.
    pub agent: Agent<N, TEXT>,
}

impl<D: Device, const N: usize, const TEXT: usize> Tap<D, N, TEXT> {
    /// Send an announcement if one is due. Call this after each `Interface::poll`, and at least
    /// every few hundred milliseconds even if smoltcp has nothing to do.
    ///
    /// `build` gets a buffer of 512 bytes and the time to live. It writes the frame and returns its
    /// length, or `None` if it can't. The agent counts the frame as sent in both cases.
    pub fn poll_lldp(
        &mut self,
        now: Instant,
        link_up: bool,
        build: impl FnOnce(&mut [u8], u16) -> Option<usize>,
    ) {
        // Check that the device can send before asking the agent: when `poll` returns `true`, the
        // agent has already counted the frame as sent.
        let tx = self.device.transmit(now);
        let link = match (link_up, &tx) {
            (false, _) => Link::Down,
            (true, None) => Link::Busy,
            (true, Some(_)) => Link::Up,
        };
        if !self.agent.poll(millis(now), link) {
            return;
        }
        let Some(tx) = tx else { return };
        let mut buf = [0; 512];
        if let Some(frame) =
            build(&mut buf, self.agent.config().ttl()).and_then(|len| buf.get(..len))
        {
            tx.consume(frame.len(), |to| to.copy_from_slice(frame));
        }
    }
}

impl<D: Device, const N: usize, const TEXT: usize> Device for Tap<D, N, TEXT> {
    type RxToken<'a>
        = TapRx<'a, D::RxToken<'a>, N, TEXT>
    where
        Self: 'a;
    type TxToken<'a>
        = D::TxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, now: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let (rx, tx) = self.device.receive(now)?;
        Some((
            TapRx {
                rx,
                agent: &mut self.agent,
                now,
            },
            tx,
        ))
    }
    fn transmit(&mut self, now: Instant) -> Option<Self::TxToken<'_>> {
        self.device.transmit(now)
    }
    fn capabilities(&self) -> DeviceCapabilities {
        self.device.capabilities()
    }
}

/// A received frame that the agent sees before smoltcp does.
pub struct TapRx<'a, R, const N: usize, const TEXT: usize> {
    rx: R,
    agent: &'a mut Agent<N, TEXT>,
    now: Instant,
}

impl<R: RxToken, const N: usize, const TEXT: usize> RxToken for TapRx<'_, R, N, TEXT> {
    fn consume<T, F: FnOnce(&[u8]) -> T>(self, f: F) -> T {
        self.rx.consume(|frame| {
            if frame.get(12..14) == Some(&ETHERTYPE[..]) {
                self.agent.receive(frame, millis(self.now));
            }
            f(frame) // smoltcp drops an LLDP frame by itself
        })
    }
    fn meta(&self) -> PacketMeta {
        self.rx.meta()
    }
}

fn millis(now: Instant) -> u64 {
    u64::try_from(now.total_millis()).unwrap_or(0)
}

// so that `cargo test -p example-smoltcp` runs the example in the repository's README
#[cfg(doctest)]
#[doc = include_str!("../../../README.md")]
struct Readme;
