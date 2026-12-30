//! Run the crate over real frames and malformed ones. Three frames are in the tests themselves
//! (tests/common). The rest are other projects' test files, including malformed frames found by
//! fuzzers. Those are not in the repository: tools/fetch_corpus.sh downloads them into testdata/,
//! and the tests use them if they are there.
mod common;
use lldp_wire::{Frame, Neighbor};

/// Exercise every code path on a frame; none of it may panic.
fn poke(frame: &[u8]) {
    let _ = common::digest(frame);
    let _ = Neighbor::parse(frame);
    if let Ok(f) = Frame::new(frame) {
        let _ = f.validate();
        let _ = f.tlvs().count();
    }
}

fn all_frames() -> Vec<Vec<u8>> {
    let kept = [common::M4250_ACCESS, common::M4250_TRUNK, common::EERO].map(common::unhex);
    let files = common::corpus()
        .into_iter()
        .filter(|p| p.extension().is_none_or(|e| e != "txt"))
        .flat_map(|p| common::frames(&common::testdata(&p)));
    kept.into_iter().chain(files).collect()
}

/// The smallest number of frames to expect: `kept` from the tests themselves, plus `fetched` if
/// the other projects' files are there.
fn least(kept: usize, fetched: usize) -> usize {
    kept + if common::fetched() { fetched } else { 0 }
}

#[test]
fn the_corpus_is_all_there() {
    let lldp = all_frames()
        .iter()
        .filter(|f| Frame::new(f).is_ok())
        .count();
    let least = least(3, 260);
    assert!(
        lldp >= least,
        "only {lldp} LLDP frames, of {least} at the least"
    );
}

/// FNV-1a hash of the reviewed digest of the downloaded files. The digest contains text from those
/// files, so it is not in the repository either.
const REVIEWED: u64 = 0xE530_FB90_DA23_10FC;
fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xCBF2_9CE4_8422_2325, |h, b| {
        (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3)
    })
}

/// The digest of the downloaded files must be the reviewed one. After an intended change, write it
/// out with `LLDP_BLESS=1 cargo test`, compare it with tcpdump's decode
/// (tools/compare_tcpdump.py), and review what changed.
#[test]
fn corpus_matches_the_reviewed_digest() {
    if !common::fetched() {
        return;
    }
    let got = common::digest_corpus();
    if std::env::var("LLDP_BLESS").is_ok() {
        std::fs::write(common::reviewed(), &got).unwrap();
    }
    assert_eq!(
        fnv(&got),
        REVIEWED,
        "the digest of the downloaded files has changed (LLDP_BLESS=1 writes it to testdata/expected.txt; once reviewed, put its hash {:#x} in REVIEWED)",
        fnv(&got)
    );
}

#[test]
fn every_truncation_of_every_frame_is_handled() {
    for frame in all_frames() {
        for cut in 0..=frame.len() {
            poke(&frame[..cut]);
        }
    }
}

/// A small deterministic fuzzer: flip, overwrite, cut and splice bytes of real frames, about
/// 220,000 variants in all, the same ones on every run over the same frames.
#[test]
fn mutated_frames_are_handled() {
    let frames = all_frames();
    let mut x = 0x2545_F491_4F6C_DD1Du64; // xorshift64
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..220_000 / frames.len() {
        for frame in &frames {
            let mut f = frame.clone();
            if f.is_empty() {
                continue;
            }
            for _ in 0..1 + rnd() % 4 {
                let i = (rnd() % f.len() as u64) as usize;
                match rnd() % 5 {
                    0 => f[i] ^= 1 << (rnd() % 8),
                    1 => f[i] = rnd() as u8,
                    2 => f[i] = [0x00, 0xFF, 0xFE, 0x7F, 0x01][(rnd() % 5) as usize],
                    3 => f.truncate(i.max(1)),
                    _ => {
                        let other = &frames[(rnd() % frames.len() as u64) as usize];
                        let j = (rnd() % other.len().max(1) as u64) as usize;
                        f.extend_from_slice(&other[j.min(other.len())..]);
                    }
                }
            }
            if round % 16 == 0 {
                f.truncate(1518);
            }
            poke(&f);
        }
    }
}

#[test]
fn every_real_neighbour_survives_a_rebuild() {
    // Re-emit each accepted frame's TLVs through the builder and check the digest is unchanged:
    // the builder and the parser agree on every TLV in the corpus.
    let (mut checked, mut unsendable) = (0, 0);
    for frame in all_frames() {
        let Ok(f) = Frame::new(&frame) else { continue };
        if f.validate().is_err() {
            continue;
        }
        let Ok(n) = Neighbor::from_frame(&f) else {
            continue;
        };
        let mut buf = [0u8; 1600];
        let mut b = lldp_wire::Builder::new_to(&mut buf, f.destination(), f.source());
        let (mut ended, mut whole) = (false, true);
        for t in f.tlvs() {
            let Ok(t) = t else {
                whole = false;
                break;
            }; // an optional TLV cut off by the end of the frame
            if t.kind == 0 {
                ended = true;
                break;
            }
            b.tlv(t.kind, &[t.value]);
        }
        // The builder holds frames to the rules for sending, which are stricter than those for
        // receiving: some frames in the corpus repeat a TLV, hold one that receivers discard, or add
        // TLVs to a shutdown.
        let len = match b.finish() {
            Ok(len) => len,
            Err(
                lldp_wire::Error::Duplicate(_)
                | lldp_wire::Error::InvalidTlv(_)
                | lldp_wire::Error::BadLength(_)
                | lldp_wire::Error::ShutdownNotEmpty,
            ) => {
                unsendable += 1;
                continue;
            }
            Err(e) => panic!("rebuild failed: {e:?}"),
        };
        assert_eq!(Neighbor::parse(&buf[..len]).unwrap(), n);
        if ended && whole && frame.len() >= 60 {
            assert!(len <= frame.len(), "rebuilt frame grew");
        }
        checked += 1;
    }
    println!("{checked} frames rebuilt, {unsendable} accepted on receipt but not sendable");
    let least = least(3, 15);
    assert!(checked >= least, "only {checked} frames were rebuilt");
}
