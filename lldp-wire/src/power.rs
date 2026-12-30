//! Power over Ethernet: the parts of the Power Via MDI TLV that agree on how much power a device
//! gets (IEEE Std 802.3-2022, 79.3.2).
use crate::{Builder, dot3, oui};

/// What the sender is, and the PoE type it reports (Table 79-7). The standard calls the end that
/// supplies power the PSE, and the end that is powered the PD. Types 3 and 4 report themselves as
/// type 2 here: [`PowerExt::setup`] tells them apart.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PowerType {
    /// Supplies power: type 2, 3 or 4.
    Type2Pse,
    /// Is powered: type 2, 3 or 4.
    Type2Pd,
    /// Supplies power: type 1.
    Type1Pse,
    /// Is powered: type 1.
    Type1Pd,
}
impl PowerType {
    /// Whether the sender supplies power, rather than being powered.
    pub const fn is_pse(self) -> bool {
        matches!(self, Self::Type1Pse | Self::Type2Pse)
    }
}

/// Where the sender's power comes from (Table 79-7).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PowerSource {
    /// It didn't say.
    Unknown,
    /// A powered device: only from the cable.
    Pse,
    /// A powered device: from the cable, and from a supply of its own.
    PseAndLocal,
    /// A supplying device: from its main supply.
    Primary,
    /// A supplying device: from its backup supply.
    Backup,
    /// A value that the standard reserves.
    Reserved,
}

/// How important it is that a device keeps its power (Table 79-7).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub enum PowerPriority {
    /// Not known, or not set.
    #[default]
    Unknown,
    /// The most important.
    Critical,
    /// Important.
    High,
    /// The first to lose power.
    Low,
}

/// The fields with which both ends agree on the power (79.3.2.4 to 79.3.2.6, the "DLL
/// classification extension"). Powers are in units of 0.1 W, as sent, measured at the powered
/// device's end of the cable. The standard allows up to 999.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct DllPower {
    /// What the sender is.
    pub power_type: PowerType,
    /// Where its power comes from.
    pub source: PowerSource,
    /// The powered device can take power on all four pairs at once ("PD 4PID").
    pub four_pair: bool,
    /// The priority of the powered device.
    pub priority: PowerPriority,
    /// The power that the powered device asks for. From a supplying device, this is the request it
    /// has seen.
    pub requested: u16,
    /// The power that the supplying device allows. From a powered device, this is the value it has
    /// seen.
    pub allocated: u16,
}
impl DllPower {
    pub(crate) fn decode(d: &[u8]) -> Option<Self> {
        let &[bits, r0, r1, a0, a1, ..] = d else {
            return None;
        };
        let power_type = match bits >> 6 {
            0 => PowerType::Type2Pse,
            1 => PowerType::Type2Pd,
            2 => PowerType::Type1Pse,
            _ => PowerType::Type1Pd,
        };
        Some(DllPower {
            power_type,
            source: match (bits >> 4 & 3, power_type.is_pse()) {
                (0, _) => PowerSource::Unknown,
                (1, false) => PowerSource::Pse,
                (3, false) => PowerSource::PseAndLocal,
                (1, true) => PowerSource::Primary,
                (2, true) => PowerSource::Backup,
                _ => PowerSource::Reserved,
            },
            four_pair: bits & 4 != 0,
            priority: match bits & 3 {
                0 => PowerPriority::Unknown,
                1 => PowerPriority::Critical,
                2 => PowerPriority::High,
                _ => PowerPriority::Low,
            },
            requested: u16::from_be_bytes([r0, r1]),
            allocated: u16::from_be_bytes([a0, a1]),
        })
    }

    /// Whether this, from the supplying device, allows the power you asked for: it has seen that
    /// request, and allows at least as much. Until then, don't draw more than you did before. An
    /// allowance over 99.9 W isn't valid, and allows nothing.
    pub fn grants(&self, requested: PowerValue) -> bool {
        self.power_type.is_pse()
            && self.requested == requested.get()
            && (requested.get()..=PowerValue::MAX).contains(&self.allocated)
    }
}

/// The fields that PoE types 3 and 4 add (79.3.2.7 to 79.3.2.13). Each method reads one from the
/// frame, as sent. Powers are in units of 0.1 W. "A" and "B" are the two sets of pairs, for a device
/// that is powered separately on each (a "dual-signature" device). A single-signature device sends 0
/// for them.
#[derive(PartialEq, Eq, Clone, Copy)]
pub struct PowerExt<'a>(&'a [u8; 17]);
impl<'a> PowerExt<'a> {
    pub(crate) fn decode(d: &'a [u8]) -> Option<Self> {
        d.first_chunk().map(Self)
    }

    /// The power asked for on A.
    pub fn requested_a(&self) -> u16 {
        u16::from_be_bytes([self.0[0], self.0[1]])
    }
    /// The power asked for on B.
    pub fn requested_b(&self) -> u16 {
        u16::from_be_bytes([self.0[2], self.0[3]])
    }
    /// The power allowed on A.
    pub fn allocated_a(&self) -> u16 {
        u16::from_be_bytes([self.0[4], self.0[5]])
    }
    /// The power allowed on B.
    pub fn allocated_b(&self) -> u16 {
        u16::from_be_bytes([self.0[6], self.0[7]])
    }
    /// The power status bits (Table 79-14). [`PowerExt::class`] reads the class from them.
    pub fn status(&self) -> u16 {
        u16::from_be_bytes([self.0[8], self.0[9]])
    }
    /// The system setup bits (Table 79-15): the exact type, and whether the loads on A and B are
    /// separate.
    pub fn setup(&self) -> u8 {
        self.0[10]
    }
    /// The most that the supplying device could allow.
    pub fn max_available(&self) -> u16 {
        u16::from_be_bytes([self.0[11], self.0[12]])
    }
    /// The Autoclass bits (Table 79-17).
    pub fn autoclass(&self) -> u8 {
        self.0[13]
    }
    /// The power down field (Table 79-18), 24 bits. [`PowerExt::power_down_s`] reads it.
    pub fn power_down(&self) -> u32 {
        u32::from_be_bytes([0, self.0[14], self.0[15], self.0[16]])
    }
    /// The power class, 1 to 8. `None` for a dual-signature device, or a reserved value.
    pub fn class(&self) -> Option<u8> {
        let class = self.0[9] & 0x0F;
        (1..=8).contains(&class).then_some(class)
    }
    /// If the powered device asks to be switched off: for how many seconds, 0 meaning for good.
    pub fn power_down_s(&self) -> Option<u32> {
        (self.power_down() >> 18 == POWER_DOWN_REQUEST).then_some(self.power_down() & 0x3_FFFF)
    }
}
impl core::fmt::Debug for PowerExt<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PowerExt")
            .field("requested_a", &self.requested_a())
            .field("requested_b", &self.requested_b())
            .field("allocated_a", &self.allocated_a())
            .field("allocated_b", &self.allocated_b())
            .field("status", &self.status())
            .field("setup", &self.setup())
            .field("max_available", &self.max_available())
            .field("autoclass", &self.autoclass())
            .field("power_down", &self.power_down())
            .finish()
    }
}
/// The value that asks for power down (Table 79-18). Any other is ignored.
const POWER_DOWN_REQUEST: u32 = 0x1D;

/// An amount of power that a device can ask for: 0.1 W to 99.9 W, in units of 0.1 W.
#[derive(Debug, PartialEq, Eq, Clone, Copy, PartialOrd, Ord)]
pub struct PowerValue(u16);
impl PowerValue {
    /// The most that the standard allows, in units of 0.1 W.
    const MAX: u16 = 999;

    /// `tenths` is in units of 0.1 W: 255 is 25.5 W. `None` unless it is from 1 to 999.
    ///
    /// ```
    /// use lldp_wire::PowerValue;
    /// const REQUEST: PowerValue = PowerValue::new(255).unwrap();
    /// assert_eq!(PowerValue::new(1000), None);
    /// ```
    pub const fn new(tenths: u16) -> Option<Self> {
        if tenths >= 1 && tenths <= Self::MAX {
            Some(PowerValue(tenths))
        } else {
            None
        }
    }
    /// The amount, in units of 0.1 W.
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// The type and class of a powered device. It is fixed by the device's power circuit: its data
/// sheet gives it. For types 3 and 4 these are the single-signature ones.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[allow(missing_docs)] // the names say it all
pub enum PdClass {
    Type1Class0,
    Type1Class1,
    Type1Class2,
    Type1Class3,
    Type2Class4,
    Type3Class1,
    Type3Class2,
    Type3Class3,
    Type3Class4,
    Type3Class5,
    Type3Class6,
    Type4Class7,
    Type4Class8,
}
impl PdClass {
    /// The type (1 to 4) and the class (0 to 8).
    const fn numbers(self) -> (u8, u8) {
        match self {
            Self::Type1Class0 => (1, 0),
            Self::Type1Class1 => (1, 1),
            Self::Type1Class2 => (1, 2),
            Self::Type1Class3 => (1, 3),
            Self::Type2Class4 => (2, 4),
            Self::Type3Class1 => (3, 1),
            Self::Type3Class2 => (3, 2),
            Self::Type3Class3 => (3, 3),
            Self::Type3Class4 => (3, 4),
            Self::Type3Class5 => (3, 5),
            Self::Type3Class6 => (3, 6),
            Self::Type4Class7 => (4, 7),
            Self::Type4Class8 => (4, 8),
        }
    }
}

/// Where a powered device's power comes from, for [`PdPower`].
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub enum PdSource {
    /// The device can't tell.
    #[default]
    Unknown,
    /// Only the cable.
    Pse,
    /// The cable, and a supply of its own.
    PseAndLocal,
}

/// What a powered device sends to ask for power, with [`Builder::power_pd`].
///
/// 1. At first, set `requested` and `allocated` to what your class gives you.
/// 2. When a frame from the supplying device arrives, copy its [`DllPower::allocated`] into
///    `allocated`. [`Neighbor::power`](crate::Neighbor::power) has it.
/// 3. To get another amount of power, change `requested`. Draw more only when
///    [`DllPower::grants`] says yes.
/// 4. After you lower `requested`, wait until the other end's [`DllPower::requested`] shows the lower
///    value before you raise it again. Otherwise its old answer looks like a new one.
///
/// Send a new frame at once after each change.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct PdPower {
    /// The device's type and class.
    pub class: PdClass,
    /// Where its power comes from.
    pub source: PdSource,
    /// It can take power on all four pairs at once.
    pub four_pair: bool,
    /// Its priority, if one has been set.
    pub priority: PowerPriority,
    /// The most power it needs, at its end of the cable.
    pub requested: PowerValue,
    /// The power it was last allowed, in units of 0.1 W, copied from the supplying device.
    pub allocated: u16,
}
impl PdPower {
    /// The basic fields and the ones that agree on the power: 8 octets.
    fn octets(&self) -> [u8; 8] {
        let (kind, class) = self.class.numbers();
        let power_type = if kind == 1 { 0xC0 } else { 0x40 };
        let source = match self.source {
            PdSource::Unknown => 0,
            PdSource::Pse => 0x10,
            PdSource::PseAndLocal => 0x30,
        };
        let priority = match self.priority {
            PowerPriority::Unknown => 0,
            PowerPriority::Critical => 1,
            PowerPriority::High => 2,
            PowerPriority::Low => 3,
        };
        let four_pair = if self.four_pair { 4 } else { 0 };
        let r = self.requested.get().to_be_bytes();
        let a = self.allocated.to_be_bytes();
        // The first octet says that this is a powered device. The standard doesn't define the next
        // two for one, so they hold values that are valid from a supplying device: the signal pairs,
        // and the class.
        [
            0,
            1,
            class.min(4) + 1,
            power_type | source | four_pair | priority,
            r[0],
            r[1],
            a[0],
            a[1],
        ]
    }
}

impl Builder<'_> {
    /// IEEE 802.3 Power Via MDI, from a powered device: how much power it asks for. See [`PdPower`].
    ///
    /// Only add this while the device is powered through this port. A type 3 or 4 device uses
    /// [`power_pd_extended`](Builder::power_pd_extended) instead when the other end is type 3 or 4.
    pub fn power_pd(&mut self, power: &PdPower) -> &mut Self {
        self.org(oui::IEEE_8023, dot3::POWER_VIA_MDI, &power.octets())
    }

    /// Like [`power_pd`](Builder::power_pd), with the fields for types 3 and 4, for a
    /// single-signature device. A device of type 1 or 2 must not send those, so for one this is the
    /// same as `power_pd`.
    ///
    /// Send this when the supplying device is type 3 or 4: its frames have
    /// [`Neighbor::power_ext`](crate::Neighbor::power_ext), or its first classification pulse is a
    /// long one. Some older devices ignore the whole TLV when it has these fields.
    pub fn power_pd_extended(&mut self, power: &PdPower) -> &mut Self {
        let (kind, class) = power.class.numbers();
        if kind < 3 {
            return self.power_pd(power);
        }
        // powered, single-signature; no class of its own for A and B; the class
        let status = [0x10 | 0x03, 0xF0 | class];
        let setup = if kind == 3 { 2 << 1 } else { 4 << 1 };
        let mut data = [0; 25];
        let (first, ext) = data.split_at_mut(8);
        first.copy_from_slice(&power.octets());
        // the powers for A and B stay 0, and so do the fields after `setup`
        for (to, from) in ext.iter_mut().skip(8).zip([status[0], status[1], setup]) {
            *to = from;
        }
        self.org(oui::IEEE_8023, dot3::POWER_VIA_MDI, &data)
    }
}
