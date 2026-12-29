#!/bin/bash
# Fetch other projects' LLDP test captures into testdata/ (tcpdump/ and lldpd/ there, which git
# ignores), with each project's licence beside them, at the commits the reviewed digest in
# tests/corpus.rs was made from. testdata/SOURCES.txt lists them. Needs curl.
set -euo pipefail
cd "$(dirname "$0")/../testdata"
get() { # repo, commit, destination directory, paths...
  local repo=$1 commit=$2 dest=$3; shift 3
  mkdir -p "$dest"
  curl -fsSL "https://raw.githubusercontent.com/$repo/$commit/LICENSE" -o "LICENSE-$dest"
  for p in "$@"; do curl -fsSL "https://raw.githubusercontent.com/$repo/$commit/$p" -o "$dest/$(basename "$p")"; done
}
get the-tcpdump-group/tcpdump eebca9915dc33ce4724ca55010c507c80f519c1b tcpdump \
  tests/LLDP_and_CDP.pcap tests/lldp-app-priority.pcap tests/lldp-infinite-loop-1.pcap tests/lldp-infinite-loop-2.pcap \
  tests/lldp_8021_linkagg.pcap tests/lldp_8023_mtu-oobr.pcap tests/lldp_asan.pcap tests/lldp_mgmt_addr_tlv_asan.pcap tests/lldp_mudurl.pcap
get lldpd/lldpd f3408d1786cd71a6f1c705e4fa8eae88f1cb7514 lldpd \
  tests/fuzzing_seed_corpus/fuzz_lldp_seed_corpus/lldp.0.raw tests/fuzzing_seed_corpus/fuzz_lldp_seed_corpus/lldp.1.raw \
  tests/integration/data/8023bt.pcap tests/integration/data/connectx.pcap tests/integration/data/med-loc-malformed.pcap tests/integration/data/sg200.pcap
