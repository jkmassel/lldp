//! Print what the crate reads from every LLDP frame in the given files. Each file is an Ethernet
//! capture (pcap, not pcapng) or one raw frame. Without arguments, print the test captures that
//! tools/fetch_corpus.sh downloads.
//!
//!     cargo run -p lldp-wire --example lldp_dump [file ...]
#[path = "../tests/common/mod.rs"]
mod common;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print!("{}", common::digest_corpus());
        return;
    }
    for a in args {
        for (i, frame) in common::frames(std::path::Path::new(&a)).iter().enumerate() {
            if frame.len() >= 14 && frame[12..14] != lldp_wire::ETHERTYPE {
                continue;
            }
            println!("== {a} #{} ({} bytes)", i + 1, frame.len());
            print!("{}", common::digest(frame));
        }
    }
}
