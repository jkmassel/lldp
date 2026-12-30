//! LLDP-MED (ANSI/TIA-1057): how a switch tells a phone, a camera or another "endpoint" which VLAN
//! and priorities to use. Only the Capabilities and Network Policy TLVs are here.
use crate::{Builder, Frame, Tlv, VlanId, med, oui};

/// What kind of device sends LLDP-MED (10.2.2.2).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum MedDevice {
    /// Class I: any endpoint that isn't one of the next two, such as a sensor or a controller.
    Endpoint,
    /// Class II: an endpoint that handles audio or video streams, such as a camera or a media gateway.
    MediaEndpoint,
    /// Class III: an endpoint that a person talks through, such as a phone.
    CommunicationEndpoint,
    /// A switch, router or access point.
    NetworkConnectivity,
}
impl MedDevice {
    /// Its number in a frame.
    pub const fn number(self) -> u8 {
        match self {
            Self::Endpoint => 1,
            Self::MediaEndpoint => 2,
            Self::CommunicationEndpoint => 3,
            Self::NetworkConnectivity => 4,
        }
    }
    /// `None` for a number that has no meaning.
    pub const fn from_number(number: u8) -> Option<Self> {
        Some(match number {
            1 => Self::Endpoint,
            2 => Self::MediaEndpoint,
            3 => Self::CommunicationEndpoint,
            4 => Self::NetworkConnectivity,
            _ => return None,
        })
    }
}

/// What a neighbour says about its LLDP-MED support, from [`Frame::med_capabilities`].
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct MedCapabilities {
    /// What kind of device it is. `None` if it didn't say, or gave a number that has no meaning.
    pub device: Option<MedDevice>,
    /// The TLVs it supports: bits from [`mod@crate::med`].
    pub supported: u16,
}

/// What the traffic is for (10.2.3.1). Each can have a policy of its own.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Application {
    /// Voice, on a phone or something like it.
    Voice,
    /// Setting up voice calls, if that has another policy than `Voice`.
    VoiceSignaling,
    /// Voice for guests and visitors.
    GuestVoice,
    /// Setting up guests' calls, if that has another policy than `GuestVoice`.
    GuestVoiceSignaling,
    /// Voice from a program on a computer.
    SoftphoneVoice,
    /// Video conferencing.
    VideoConferencing,
    /// Video broadcast or multicast to many receivers.
    StreamingVideo,
    /// Setting up video calls, if that has another policy than `VideoConferencing`.
    VideoSignaling,
}
impl Application {
    /// Its number in a frame.
    pub const fn number(self) -> u8 {
        match self {
            Self::Voice => 1,
            Self::VoiceSignaling => 2,
            Self::GuestVoice => 3,
            Self::GuestVoiceSignaling => 4,
            Self::SoftphoneVoice => 5,
            Self::VideoConferencing => 6,
            Self::StreamingVideo => 7,
            Self::VideoSignaling => 8,
        }
    }
}

/// A priority for a frame's VLAN tag (IEEE 802.1Q PCP): 0 to 7.
#[derive(Debug, PartialEq, Eq, Clone, Copy, PartialOrd, Ord, Hash)]
pub struct VlanPriority(u8);
impl VlanPriority {
    /// `None` if `priority` is over 7.
    pub const fn new(priority: u8) -> Option<Self> {
        if priority <= 7 {
            Some(Self(priority))
        } else {
            None
        }
    }
    /// The number.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// A Diffserv code point, for the header of an IP packet (RFC 2474): 0 to 63.
///
/// It is the upper six bits of the header's octet, so write `dscp.get() << 2` there.
#[derive(Debug, PartialEq, Eq, Clone, Copy, PartialOrd, Ord, Hash)]
pub struct Dscp(u8);
impl Dscp {
    /// `None` if `dscp` is over 63.
    pub const fn new(dscp: u8) -> Option<Self> {
        if dscp <= 63 { Some(Self(dscp)) } else { None }
    }
    /// The number.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// How to send an application's traffic (10.2.3).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum NetworkPolicy {
    /// An endpoint needs a policy for this application, and doesn't have one yet. A switch doesn't
    /// send this.
    Unknown,
    /// Without a VLAN tag.
    Untagged {
        /// For the IP header.
        dscp: Dscp,
    },
    /// With a VLAN tag that only gives a priority: its VLAN number is 0. The traffic stays in the
    /// port's own VLAN.
    PriorityTagged {
        /// For the VLAN tag.
        priority: VlanPriority,
        /// For the IP header.
        dscp: Dscp,
    },
    /// In a VLAN, with a tag.
    Tagged {
        /// The VLAN.
        vlan: VlanId,
        /// For the VLAN tag.
        priority: VlanPriority,
        /// For the IP header.
        dscp: Dscp,
    },
}
impl NetworkPolicy {
    /// From the three octets after the application: the flags U, T and X, the VLAN (12 bits), the
    /// priority (3 bits) and the DSCP (6 bits). `None` for the reserved VLAN 4095.
    fn decode([a, b, c]: [u8; 3]) -> Option<Self> {
        let bits = u32::from_be_bytes([0, a, b, c]);
        let priority = VlanPriority((bits >> 6 & 7) as u8);
        let dscp = Dscp((bits & 0x3F) as u8);
        Some(if bits & UNKNOWN != 0 {
            Self::Unknown
        } else if bits & TAGGED == 0 {
            Self::Untagged { dscp }
        } else {
            match (bits >> 9 & 0xFFF) as u16 {
                0 => Self::PriorityTagged { priority, dscp },
                vlan => Self::Tagged {
                    vlan: VlanId::new(vlan)?,
                    priority,
                    dscp,
                },
            }
        })
    }
    /// Those three octets. Fields that the receiver ignores are 0.
    fn octets(self) -> [u8; 3] {
        let tag = |vlan: u16, p: VlanPriority, d: Dscp| {
            TAGGED | u32::from(vlan) << 9 | u32::from(p.0) << 6 | u32::from(d.0)
        };
        let bits = match self {
            Self::Unknown => UNKNOWN,
            Self::Untagged { dscp } => u32::from(dscp.0),
            Self::PriorityTagged { priority, dscp } => tag(0, priority, dscp),
            Self::Tagged {
                vlan,
                priority,
                dscp,
            } => tag(vlan.get(), priority, dscp),
        };
        let [_, a, b, c] = bits.to_be_bytes();
        [a, b, c]
    }
}
const UNKNOWN: u32 = 1 << 23;
const TAGGED: u32 = 1 << 22;

impl Frame<'_> {
    /// Give `f` the subtype and data of each LLDP-MED TLV, if the frame is valid. One that comes
    /// before the Capabilities TLV is left out, as the standard says (11.4).
    fn med(&self, f: &mut dyn FnMut(u8, &[u8])) -> bool {
        let mut started = false;
        self.walk(&mut |tlv| {
            if let Tlv::Org(org) = tlv
                && org.oui == oui::TIA_MED
            {
                started |= org.subtype == med::CAPABILITIES && org.data.len() >= 3;
                if started {
                    f(org.subtype, org.data);
                }
            }
        })
        .is_ok()
    }

    /// What the sender says about its LLDP-MED support. `None` if it doesn't have any, or the frame
    /// isn't valid.
    pub fn med_capabilities(&self) -> Option<MedCapabilities> {
        let mut found = None;
        let valid = self.med(&mut |subtype, data| {
            if let (med::CAPABILITIES, &[a, b, device, ..]) = (subtype, data) {
                found = Some(MedCapabilities {
                    device: MedDevice::from_number(device),
                    supported: u16::from_be_bytes([a, b]),
                });
            }
        });
        found.filter(|_| valid)
    }

    /// The policy that the sender gives for `application`. From a switch, this is how to send that
    /// traffic. From an endpoint, it is what the endpoint does.
    ///
    /// `None` if there is no such policy, if it has the reserved VLAN 4095, or if the frame isn't
    /// valid.
    ///
    /// A switch sends policies only after it has heard an LLDP-MED device on the port, so send
    /// [`Builder::med`] first. Any device on the link can send this frame: it proves nothing about
    /// who sent it.
    pub fn network_policy(&self, application: Application) -> Option<NetworkPolicy> {
        let mut found = None;
        let valid = self.med(&mut |subtype, data| {
            if let (med::NETWORK_POLICY, &[app, a, b, c, ..]) = (subtype, data)
                && app == application.number()
            {
                found = NetworkPolicy::decode([a, b, c]);
            }
        });
        found.filter(|_| valid)
    }
}

impl Builder<'_> {
    /// LLDP-MED: what kind of device this is, and its network policies. It writes the Capabilities
    /// TLV, which must be the first, and then a Network Policy TLV for each application. Call this only
    /// once, and before adding any other LLDP-MED TLV: `finish` doesn't check that.
    ///
    /// An endpoint lists the applications it has, each with [`NetworkPolicy::Unknown`] until the
    /// switch has given it a policy, and after that with the policy it uses. A media or
    /// communication endpoint must list at least one. If an application is listed twice, only the first
    /// is sent.
    ///
    /// LLDP-MED also requires [`mac_phy`](Builder::mac_phy) in the frame. A phone must add
    /// [`capabilities`](Builder::capabilities) with [`Capability::Telephone`](crate::Capability).
    ///
    /// ```
    /// use lldp_wire::{Application, Builder, Frame, MedDevice, NetworkPolicy};
    /// # let mac = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];
    /// # let mut buf = [0; 128];
    /// # let mut frame = Builder::new(&mut buf, mac);
    /// # frame.chassis_mac(mac).port_mac(mac).ttl(120);
    /// frame.med(MedDevice::MediaEndpoint, [(Application::StreamingVideo, NetworkPolicy::Unknown)]);
    /// # let len = frame.finish().unwrap();
    /// # let policy = Frame::new(&buf[..len]).unwrap().network_policy(Application::StreamingVideo);
    /// # assert_eq!(policy, Some(NetworkPolicy::Unknown));
    /// ```
    pub fn med(
        &mut self,
        device: MedDevice,
        policies: impl IntoIterator<Item = (Application, NetworkPolicy)>,
    ) -> &mut Self {
        let [a, b] = (med::SUPPORTS_CAPABILITIES | med::SUPPORTS_NETWORK_POLICY).to_be_bytes();
        self.org(oui::TIA_MED, med::CAPABILITIES, &[a, b, device.number()]);
        let mut sent = 0u16;
        for (application, policy) in policies {
            let app = application.number();
            if sent & 1 << app == 0 {
                sent |= 1 << app;
                let [a, b, c] = policy.octets();
                self.org(oui::TIA_MED, med::NETWORK_POLICY, &[app, a, b, c]);
            }
        }
        self
    }
}
