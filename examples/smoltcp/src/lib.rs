//! `lldp-agent` beside the [smoltcp](https://docs.rs/smoltcp) IP stack, on one Ethernet device.
//!
//! smoltcp drops frames that are neither IP nor ARP, and has no socket for them. So [`Tap`] goes
//! between it and the device, and shows the agent each LLDP frame on its way past. Copy it into
//! your project: it is small, and yours may want to do more there.
//!
//! The Ethernet controller has to let the frames through too: many drop multicast that wasn't
//! asked for. Add [`NEAREST_BRIDGE`](lldp_agent::lldp_wire::NEAREST_BRIDGE) to its filter.
use lldp_agent::Agent;
use lldp_agent::lldp_wire::ETHERTYPE;
use smoltcp::phy::{Device, DeviceCapabilities, PacketMeta, RxToken, TxToken};
use smoltcp::time::Instant;

/// A device whose LLDP frames are the agent's. Everything else goes through untouched.
pub struct Tap<D, const N: usize> {
    /// The device itself.
    pub device: D,
    /// The agent on this port.
    pub agent: Agent<N>,
}

impl<D: Device, const N: usize> Tap<D, N> {
    /// Send an announcement if one is due. Call this after each `Interface::poll`. `build`
    /// writes the frame and returns its length, or `None` if it couldn't.
    pub fn poll_lldp(
        &mut self,
        now: Instant,
        link_up: bool,
        build: impl FnOnce(&mut [u8], u16) -> Option<usize>,
    ) {
        // Room to send first: once the agent says a frame is due, it counts it as sent.
        let Some(tx) = self.device.transmit(now) else {
            return;
        };
        if !self.agent.poll(millis(now), link_up) {
            return;
        }
        let mut buf = [0; 512];
        if let Some(frame) =
            build(&mut buf, self.agent.config().ttl()).and_then(|len| buf.get(..len))
        {
            tx.consume(frame.len(), |to| to.copy_from_slice(frame));
        }
    }
}

impl<D: Device, const N: usize> Device for Tap<D, N> {
    type RxToken<'a>
        = TapRx<'a, D::RxToken<'a>, N>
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

/// A received frame on its way to smoltcp, by way of the agent.
pub struct TapRx<'a, R, const N: usize> {
    rx: R,
    agent: &'a mut Agent<N>,
    now: Instant,
}

impl<R: RxToken, const N: usize> RxToken for TapRx<'_, R, N> {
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

// so that `cargo test` runs the example in the repository's README
#[cfg(doctest)]
#[doc = include_str!("../../../README.md")]
struct Readme;
