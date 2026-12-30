//! Shared by the corpus test and the `lldp_dump` example: read capture files and print what the
//! crate reads from each LLDP frame, one line per TLV, in a form that is easy to diff and to
//! compare with tcpdump's own decode (tools/compare_tcpdump.py).
#![allow(dead_code)]
use lldp_wire::{Application, ChassisId, Frame, Neighbor, OrgTlv, PortId, Tlv};
use std::fmt::Write;
use std::path::{Path, PathBuf};

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

// A Netgear M4250-40G8XF-PoE+, port 0/34 (access, VLAN 5) and port 0/40 (trunk, native VLAN 1);
// and an eero 6 router, which sends no VLAN information. These are real frames, except that the
// addresses, the switch's name and the router's serial number are replaced with made-up ones of
// the same length.
pub const M4250_ACCESS: &str = "0180c200000e54077dc0de9f88cc02070454077dc0de9d040505302f3334060200780804302f33340a0a4c41422d5357495443480c504d343235302d3430473858462d506f452b20343078314720506f452b203936305720616e642038785346502b204d616e61676564205377697463682c2031332e302e352e32302c20312e302e302e31320e0400140004fe060080c201000510260501cb0071ca02000000311a312e332e362e312e342e312e343532362e3130302e31312e3337fe0c00120f020f01001300000000fe0900120f030100000000fe0600120f042400fe0c8c3bad650000000300000000fe0f0080c203000508564c414e303030350000";
pub const M4250_TRUNK: &str = "0180c200000e54077dc0de9f88cc02070454077dc0de9d040505302f3430060200780804302f34300a0a4c41422d5357495443480c504d343235302d3430473858462d506f452b20343078314720506f452b203936305720616e642038785346502b204d616e61676564205377697463682c2031332e302e352e32302c20312e302e302e31320e0400140004fe060080c201000110260501cb0071ca02000000311a312e332e362e312e342e312e343532362e3130302e31312e3337fe0c00120f020f01001300000000fe0900120f030100000000fe0600120f042400fe0c8c3bad650000000300000000fe0f0080c203000108564c414e30303031fe0f0080c203000208564c414e30303032fe0f0080c203000508564c414e30303035fe0f0080c203001508564c414e30303231fe0f0080c203001608564c414e30303232fe0f0080c203001708564c414e30303233fe0f0080c203001808564c414e30303234fe0f0080c203001908564c414e30303235fe0f0080c203001a08564c414e303032360000";
pub const EERO: &str = "0180c200000e3c5cf1c0de0088cc0207043c5cf1c0de0004020732060200780a046565726f0c176565726f2036204558414d504c453030303030303030300e04009c001c100c0501c0a80401020000000f001018110220010db8000000010000000000000001020000000f00080465746830fe0900120f030100000000fe0900120f01036cc1001e0000";

/// The Ethernet frames in a file: every packet of a pcap (classic format, either byte order,
/// Ethernet link type), or the whole file as one frame for anything else (raw fuzz seeds).
pub fn frames(path: &Path) -> Vec<Vec<u8>> {
    let d = std::fs::read(path).unwrap();
    let magic = if d.len() >= 24 {
        u32::from_le_bytes([d[0], d[1], d[2], d[3]])
    } else {
        0
    };
    let le = match magic {
        0xA1B2_C3D4 | 0xA1B2_3C4D => true,
        0xD4C3_B2A1 | 0x4D3C_B2A1 => false,
        _ => return vec![d],
    };
    let u32at = |o: usize| {
        let b = [d[o], d[o + 1], d[o + 2], d[o + 3]];
        if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    assert_eq!(
        u32at(20) & 0x0FFF_FFFF,
        1,
        "{}: not an Ethernet capture",
        path.display()
    );
    let (mut out, mut o) = (Vec::new(), 24);
    while o + 16 <= d.len() {
        let n = u32at(o + 8) as usize;
        if o + 16 + n > d.len() {
            break;
        }
        out.push(d[o + 16..o + 16 + n].to_vec());
        o += 16 + n;
    }
    out
}

/// Every file under testdata/, sorted, as paths relative to it.
pub fn corpus() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
    let mut out = Vec::new();
    for dir in std::fs::read_dir(&root).unwrap().flatten() {
        if !dir.path().is_dir() {
            continue;
        }
        for f in std::fs::read_dir(dir.path()).unwrap().flatten() {
            out.push(f.path().strip_prefix(&root).unwrap().to_path_buf());
        }
    }
    out.sort();
    out
}
pub fn testdata(rel: &Path) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(rel)
}

/// Whether all the other projects' captures have been downloaded (tools/fetch_corpus.sh does it).
/// If not, this prints a notice once. It writes to stderr directly, because the test harness hides
/// what a passing test prints.
pub fn fetched() -> bool {
    let here = ["tcpdump", "lldpd", "wireshark", "zeek"]
        .iter()
        .all(|dir| corpus().iter().any(|f| f.starts_with(dir)));
    if !here {
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| { use std::io::Write; let _ = writeln!(std::io::stderr(), "lldp-wire: NOT RUN: the tests against other projects' captures (tools/fetch_corpus.sh downloads them)"); });
    }
    here
}
/// Where the digest of the downloaded files is written.
pub fn reviewed() -> PathBuf {
    testdata(Path::new("expected.txt"))
}

fn txt(b: &[u8]) -> String {
    b.escape_ascii().to_string()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn mac(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// One line per TLV, then the outcome of validation and the neighbour digest.
pub fn digest(frame: &[u8]) -> String {
    let mut s = String::new();
    let f = match Frame::new(frame) {
        Ok(f) => f,
        Err(e) => {
            writeln!(s, "  not LLDP: {e:?}").unwrap();
            return s;
        }
    };
    for t in f.tlvs() {
        let raw = match t {
            Ok(r) => r,
            Err(e) => {
                writeln!(s, "  tlv error {e:?}").unwrap();
                break;
            }
        };
        write!(s, "  tlv {} {} ", raw.kind, raw.value.len()).unwrap();
        match raw.decode() {
            Err(e) => writeln!(s, "undecodable {e:?} {}", hex(raw.value)),
            Ok(Tlv::End) => writeln!(s, "end"),
            Ok(Tlv::ChassisId(id)) => writeln!(
                s,
                "chassis-id {} {}",
                id.subtype().number(),
                match id {
                    ChassisId::Mac(m) => mac(&m),
                    _ => txt(&raw.value[1..]),
                }
            ),
            Ok(Tlv::PortId(id)) => writeln!(
                s,
                "port-id {} {}",
                id.subtype().number(),
                match id {
                    PortId::Mac(m) => mac(&m),
                    _ => txt(&raw.value[1..]),
                }
            ),
            Ok(Tlv::Ttl(v)) => writeln!(s, "ttl {v}"),
            Ok(Tlv::PortDescription(v)) => writeln!(s, "port-description {}", txt(v)),
            Ok(Tlv::SystemName(v)) => writeln!(s, "system-name {}", txt(v)),
            Ok(Tlv::SystemDescription(v)) => writeln!(s, "system-description {}", txt(v)),
            Ok(Tlv::Capabilities { supported, enabled }) => {
                writeln!(s, "capabilities 0x{supported:04x} 0x{enabled:04x}")
            }
            Ok(Tlv::ManagementAddress(m)) => match m.ipv4() {
                Some(ip) => writeln!(
                    s,
                    "management ipv4 {}.{}.{}.{} if {} {} oid {}",
                    ip[0],
                    ip[1],
                    ip[2],
                    ip[3],
                    m.interface_numbering.number(),
                    m.interface_number,
                    hex(m.oid)
                ),
                None => writeln!(
                    s,
                    "management family {} {} if {} {} oid {}",
                    m.family.number(),
                    hex(m.address),
                    m.interface_numbering.number(),
                    m.interface_number,
                    hex(m.oid)
                ),
            },
            Ok(Tlv::Org(o)) => {
                write!(s, "org {} {} ", hex(&o.oui), o.subtype).unwrap();
                match o.decode() {
                    OrgTlv::PortVlanId(v) => writeln!(s, "port-vlan-id {v}"),
                    OrgTlv::PortAndProtocolVlanId { flags, vlan } => {
                        writeln!(s, "port-protocol-vlan 0x{flags:02x} {vlan}")
                    }
                    OrgTlv::VlanName { vlan, name } => {
                        writeln!(s, "vlan-name {vlan} {}", txt(name))
                    }
                    OrgTlv::ProtocolIdentity(id) => writeln!(s, "protocol-identity {}", hex(id)),
                    OrgTlv::VidUsageDigest(crc) => writeln!(s, "vid-usage-digest 0x{crc:08x}"),
                    OrgTlv::ManagementVid(v) => writeln!(s, "management-vid {v}"),
                    OrgTlv::MacPhy {
                        autoneg,
                        pmd_caps,
                        mau_type,
                    } => writeln!(
                        s,
                        "mac-phy 0x{autoneg:02x} 0x{pmd_caps:04x} 0x{:04x}",
                        mau_type.number()
                    ),
                    OrgTlv::PowerViaMdi {
                        support,
                        power_pair,
                        class,
                        dll,
                        ext,
                    } => writeln!(
                        s,
                        "power-via-mdi 0x{support:02x} {power_pair} {class} {} {dll:?} {ext:?}",
                        hex(&o.data[3..])
                    ),
                    OrgTlv::LinkAggregation { status, port_id } => {
                        writeln!(s, "link-aggregation 0x{status:02x} {port_id}")
                    }
                    OrgTlv::MaxFrameSize(v) => writeln!(s, "max-frame-size {v}"),
                    OrgTlv::Other => writeln!(s, "other {}", hex(o.data)),
                }
            }
            Ok(Tlv::Unknown(r)) => writeln!(s, "unknown {}", hex(r.value)),
        }
        .unwrap();
    }
    let n = Neighbor::from_frame(&f);
    let ip = n
        .as_ref()
        .ok()
        .and_then(|n| n.management_ip)
        .unwrap_or([0; 4]);
    match n {
        Err(e) => writeln!(s, "  result: rejected {e:?}"),
        Ok(n) => writeln!(s, "  result: chassis={} port={} ttl={} name={} description={} port-description={} management={}.{}.{}.{} vlan={} vlan-name={} max-frame={} pse={}",
            txt(n.chassis_id.as_bytes()), txt(n.port_id.as_bytes()), n.ttl, txt(n.system_name.as_bytes()), txt(n.system_description.as_bytes()),
            txt(n.port_description.as_bytes()), ip[0], ip[1], ip[2], ip[3],
            n.port_vlan.unwrap_or(0), txt(n.port_vlan_name.as_bytes()), n.max_frame_size.unwrap_or(0), n.power_sourcing),
    }.unwrap();
    if let Some(c) = f.med_capabilities() {
        write!(s, "  med: {:?} 0x{:04x}", c.device, c.supported).unwrap();
        for app in [
            Application::Voice,
            Application::VoiceSignaling,
            Application::GuestVoice,
            Application::GuestVoiceSignaling,
            Application::SoftphoneVoice,
            Application::VideoConferencing,
            Application::StreamingVideo,
            Application::VideoSignaling,
        ] {
            if let Some(policy) = f.network_policy(app) {
                write!(s, " {app:?}={policy:?}").unwrap();
            }
        }
        s.push('\n');
    }
    s
}

/// The digest of every LLDP frame in the corpus, headed by file and packet number (counting
/// every packet in the file, as tcpdump does).
pub fn digest_corpus() -> String {
    let mut s = String::new();
    for rel in corpus() {
        if rel.extension().is_some_and(|e| e == "txt") {
            continue;
        }
        for (i, frame) in frames(&testdata(&rel)).iter().enumerate() {
            if frame.len() >= 14 && frame[12..14] != lldp_wire::ETHERTYPE {
                continue;
            } // CDP and the like
            writeln!(s, "== {} #{} ({} bytes)", rel.display(), i + 1, frame.len()).unwrap();
            s.push_str(&digest(frame));
        }
    }
    s
}
