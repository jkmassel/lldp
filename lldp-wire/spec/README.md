# How the crates follow the standard

`tests/spec.rs` checks `lldp-wire` against IEEE Std 802.1AB-2016 clause by clause, and against
the two documents that define the IEEE 802.1 and IEEE 802.3 TLVs. This page lists the documents,
which test covers which rule, how the agent follows Clause 9, and what was not checked.

## Sources

- IEEE Std 802.1AB-2016: LLDP itself, the current edition.
- IEEE Std 802.1Q-2022, Annex D: the IEEE 802.1 TLVs.
- IEEE Std 802.3-2022, Clause 79: the IEEE 802.3 TLVs.
- ANSI/TIA-1057 (LLDP-MED): its Capabilities and Network Policy TLVs. The tests use
  [draft 07](https://www.cs.columbia.edu/sip/draft/civic/notes/LLDP-MED%20Draft%2007-R1.doc) of it:
  see "Not checked".

They are the copyright of IEEE and TIA, and are not in the repository; `.gitignore` here keeps local copies out
of it.

802.1AB-2016 cites the 2014 and 2012 editions of those two documents by date; the tests use the
2022 ones, which are what current equipment follows.

Figure D-5 of IEEE Std 802.1Q-2022 (VID Usage Digest) is printed as a copy of Figure D-4. The
text around it says the digest is a CRC-32, so the test takes it to be four octets.

## An unclear rule: extra octets in a fixed-length TLV

802.1AB-2005 said that octets beyond a TLV's fields are ignored. The 2016 edition dropped that
sentence and added 9.2.7.7.2 d): a TLV is discarded if "the TLV information string length is
greater than the maximum permitted length … as specified for that TLV". Read strictly, a Port
VLAN ID TLV of 7 octets (the figure says 6) would be discarded.

The crate applies d) to the optional basic TLVs, whose lengths 802.1AB itself fixes. For the IEEE
802.1 and IEEE 802.3 TLVs it follows the 2005 rule, and reads the fields it knows from the front
(`octets_beyond_the_fields_…`). The reason is that new editions add fields to the end of these
TLVs. Power Via MDI can be 7, 12 or 29 octets long, and 802.3 79.3.7.1 says of its own TLV that
additional octets shall be ignored. Discarding a TLV for its length would lose a neighbour's PVID
or PoE state whenever a later edition added a field.

## How the wire crate follows each rule

| Clause | Rule | Test |
| --- | --- | --- |
| 7.1, Tables 7-1, 7-2 | Group addresses; nearest bridge by default; others on request | `c7_1_…` |
| 7.2, 7.3 | Source address, EtherType 88-CC | `c7_2_c7_3_…` |
| 7.4 b) | Only EtherType 88-CC is LLDP | `c7_4_b_…` |
| 8.1 | Octet order | `c8_1_…` |
| 8.4, Figure 8-2, Table 8-1 | TLV header, type numbers, 511-octet limit | `c8_4_…` (three tests) |
| 8.2 a) | Mandatory TLVs first and in order, on receipt and when building | `c8_2_a_…` |
| 8.2 b) | Optional TLVs in any order | `c8_2_b_optional_…` |
| 8.2, 8.2 c), 8.5.1 | End Of LLDPDU optional on receipt, last when present | `c8_2_an_lldpdu_may_end_…`, `c8_2_c_…` |
| 8.2 | A 1500-octet LLDPDU can be built | `c8_2_an_lldpdu_of_1500_…` |
| 9.2.7.7.2 f) | Nothing after End is read | `c9_2_7_7_2_f_…` |
| 9.2.7.7.1 a), b); 8.5.2, 8.5.3 | ID strings of 2 to 256 octets, non-null IDs, subtype tables | `c9_2_7_7_1_a_b_…`, `c8_5_2_c8_5_3_…`, `c8_5_2_2_c8_5_3_2_…` |
| 9.2.7.7.1 c); 8.5.4 | TTL from the first two octets; 0 to 65535; shutdown reported | `c9_2_7_7_1_c_the_ttl_…`, `c8_5_4_1_…`, `c9_2_7_7_1_c_a_shutdown_…`, `c9_2_7_3_a_shutdown_lldpdu_is_…` |
| 9.2.5.7 | msgTxInterval defaults to 30 s | `c9_2_5_7_…` |
| 8.5.5 to 8.5.7, 8.4.3 c) | Text TLVs of 0 to 255 octets when building; UTF-8 untouched | `c8_5_5_to_8_5_7_…` |
| 9.2.7.7.2 note | A repeated optional TLV does not discard the LLDPDU | `c9_2_7_7_2_note_…` |
| 8.5.8, Table 8-4 | Capability bits, TLV layout, Station Only alone | `c8_5_8_1_…` |
| 9.2.7.7.2 c) | A TLV in error does not discard the LLDPDU | `c9_2_7_7_2_c_…` |
| 9.2.7.7.2 b), e) | Short TLVs are not decoded; a truncated mandatory TLV invalidates the frame | `c9_2_7_7_2_b_…is_not_decoded`, `c9_2_7_7_2_e_a_mandatory_…` |
| 8.5.9, Figure 8-11 | Management address fields and bounds (9 to 167 octets; an address outside 1 to 31 octets discards the LLDPDU); the builder's IPv4 and IPv6 forms; a MAC address as family 6 | `c8_5_9_management_…`, `c8_5_9_the_builder_…` |
| 8.6.1, Figure 8-12 | Organizationally specific TLV layout, 507-octet limit | `c8_6_1_…` |
| 9.2.7.7.1 f), g) | Reserved types and unknown OUIs are assumed valid and handed back whole | `c9_2_7_7_1_f_g_…` |
| 9.2.5.22, Figure 9-1 | txTTL = min(65535, msgTxInterval × msgTxHold + 1): 121 s by default | `c9_2_5_22_…` |
| 9.2.7.7.2 a) | A second Chassis ID, Port ID or TTL TLV discards the LLDPDU | `c9_2_7_7_2_a_…` |
| 9.2.7.7.2 b) | A TLV shorter than its fields discards the LLDPDU | `c9_2_7_7_2_b_…discards_the_lldpdu` |
| 9.2.7.7.2 d) | A TLV with a field longer than its format allows is discarded alone (text over 255 octets, capabilities over 4, OID over 128) | `c9_2_7_7_2_d_…` |
| 9.2.7.7.2 e) | An optional TLV running past the end of the frame is discarded; the TLVs before it are passed up | `c9_2_7_7_2_e_an_optional_…` |
| 9.2.7.7.1 c) 3) i) | A TTL of zero ends validation: the shutdown is honoured whatever follows | `c9_2_7_7_1_c_validation_stops_…` |
| 8.5.9.9 f) | A Management Address TLV of the wrong length is ignored and processing of the LLDPDU ends | `c8_5_9_9_f_…` |
| 8.5.8.3 | Enabled capabilities not among system capabilities: the TLV is in error and discarded; the builder can't write one with `capabilities` | `c8_5_8_3_…` (two tests) |
| 9.2.7.7.2 c), d); 8.5.9.9 f) | The builder refuses a TLV that receivers discard | `c9_2_7_7_2_the_builder_…` |
| 9.2.7.7.1 a) 3), b) 3) | The neighbour is identified by its whole chassis ID and port ID; `MsapId::new` agrees with the frame | `c9_2_7_7_1_the_msap_identifier_…`, `c9_2_7_7_1_an_msap_id_…` |
| 8.2 b) | A VLAN name is matched to the Port VLAN ID whichever comes first | `c8_2_b_a_vlan_name_…` |
| 8.2 | An LLDPDU over 1500 octets is not built | `c8_2_an_lldpdu_over_1500_…` |
| 8.5.2.4, 8.5.3.4, 8.5.4.2, 8.5.6.3, 8.5.7.3, 8.5.8.3, 8.5.9.9 d) | One each of Chassis ID, Port ID, TTL, System Name, System Description and System Capabilities; no management address twice | `c8_5_tlvs_an_lldpdu_may_hold_only_once_…` |
| 9.1.2.2, 9.2.7.3 | A shutdown LLDPDU holds only the mandatory TLVs (and End) | `c9_2_7_3_a_shutdown_lldpdu_with_optional_…` |
| 802.1Q D.2.1 | Port VLAN ID; 0 means unknown; a reserved value (4095) is reported as sent | `q_d2_1_…` (two tests) |
| 802.1Q D.2.2 | Port And Protocol VLAN ID; reserved flag bits ignored; enabled-but-not-supported or a PPVID over 4094 is an error | `q_d2_2_…`, `q_d2_2_3_…` |
| 802.1Q D.2.3 | VLAN Name of 0 to 32 octets; several per LLDPDU | `q_d2_3_vlan_name` |
| 802.1Q D.2.4 | Protocol Identity | `q_d2_4_…` |
| 802.1Q Figure D-3, 802.1AB 9.2.7.7.2 d) | A VLAN name over 32 octets: the TLV is discarded, the LLDPDU kept | `q_d2_3_a_vlan_name_over_32_…` |
| 802.1Q D.1, D.2.5, D.2.6 | The whole basic set is supported: VID Usage Digest and Management VID are decoded | `q_d2_5_d2_6_…` |
| 802.1Q Table D-1 | The congestion notification, DCBX and EVB sets are not supported and come back undecoded | `q_d1_…` |
| 802.3 79.1.1 | Frames padded to 60 octets; LLDPDU at most 1500 | `e79_1_1_…` |
| 802.3 79.3.1 | MAC/PHY Configuration/Status, bit order of the advertised capabilities; an all-zero TLV is valid | `e79_3_1_…` (two tests) |
| 802.3 79.3.2 | Power Via MDI of 7, 12 or 29 octets; only the port class bit is defined for both ends | `e79_3_2_…` |
| 802.3 79.3.2.4 to 79.3.2.6 | The power type, source and priority, and the powers asked for and allowed | `e79_3_2_4_to_6_…` |
| 802.3 79.3.2.7 to 79.3.2.13 | The type 3 and 4 fields: the class and the power down request are decoded, and the others are given as sent | `e79_3_2_7_to_13_…` |
| 802.3 79.3.2 | What a powered device sends, for every type and single-signature class | `e79_3_2_a_powered_device_…` |
| 802.3 79.3.3 | Link Aggregation (deprecated) | `e79_3_3_…` |
| 802.3 79.3.4 | Maximum Frame Size: 1518, 1522 or 2000; other values are reported as sent | `e79_3_4_…` (two tests) |
| 802.3 Table 79-1, 79.5.3 | EEE, EEE fast wake, Additional Ethernet Capabilities and Power Via MDI Measurements are optional and come back undecoded | `e79_3_tlvs_…` |
| TIA-1057 10.2.2 | LLDP-MED Capabilities: the bits, the device type and its reserved values | `med10_2_2_…` |
| TIA-1057 10.2.3 | Network Policy: each field, and which ones to ignore when a policy is unknown or untagged; VLAN 0 and the reserved 4095 | `med10_2_3_network_policy`, `med10_2_3_1_…` |
| TIA-1057 11.4 | An LLDP-MED TLV before the Capabilities TLV is discarded | `med11_4_…` |
| TIA-1057 10.2.2.3, 10.2.3.8 | The builder sends the Capabilities TLV first, and one policy for each application | `med10_2_what_…` |

An LLDP-MED TLV that is too short is ignored, and the rest of the frame counts: 802.1AB 9.2.7.7.2 b) is
applied only to the IEEE TLVs.

## How the agent follows Clause 9

[`lldp-agent`](../../lldp-agent) keeps the neighbour table and decides when to send. Its
`tests/agent.rs` tests each rule. You choose what goes into your own frame and pass it to `Builder`.
The standard's rules for that include constant chassis and port IDs (8.5.2 and 8.5.3) and a
management address (8.5.9.4).

| Clause | The standard | The agent |
| --- | --- | --- |
| 7.4 a), 9.2.5.9 | An agent takes only frames addressed to its own LLDP address | Frames to any other destination are counted and dropped |
| 9.2.5.7, 9.2.5.22 | 30 s interval, TTL 121 s | As required |
| 9.1.1 c) | Transmit at once on a local change | When the caller calls `local_changed`, and when the link comes up |
| Figure 9-3, 9.2.5.18, 9.2.5.19 | A new neighbour starts four transmissions one second apart, the first at once | As required. Another new neighbour during the four doesn't restart the count |
| Figure 9-3, 9.2.5.16, 9.2.5.17 | A credit of at most five frames, refilled one a second | As required. It is five again when the link comes up |
| 9.1.5, 9.2.7.5 | A neighbour's information is replaced whole by each LLDPDU and aged out after its TTL | As required |
| 8.5.4 b) | A TTL of zero deletes the neighbour | As required |
| 9.1.6, Figure 9-2 | After a link failure the information stays until it ages out; it is cleared when the port comes back | As required, except that a device heard on the new link before the agent is told the link is up is kept |
| 9.1.4 | Too many neighbours: the choice of what to discard is the implementation's | `Agent<N>` keeps `N`. When the table is full, a new device is not added, only counted |
| 9.2.5 | `adminStatus`: send, receive or both | `Config::mode`, set when the agent is made. A sending agent ignores every frame; a receiving one never sends, and its table still ages |
| 9.2.5 | `adminStatus` = `disabled`, `reinitDelay` | Not implemented. To stop, the caller sends the frame that `Builder::shutdown` writes and stops polling |
| 9.2.5.21 | `tooManyNeighborsTimer` | Not implemented: a device that was not added because the table was full is added the next time it is heard, if there is room by then |
| TIA-1057 11.3.1 | An LLDP-MED endpoint begins a fast start when the link comes up | With `Config::fast_start_on_link_up` |

One rule is the agent's own: it ignores its own frames when they come back to it, once the caller has
given its IDs to `Agent::set_own_id`.

To compare neighbours, `lldp-wire` has two functions that the standard doesn't define:

- `Neighbor::same_port()` compares a 64-bit hash of the whole chassis and port IDs, along with
  the text kept of each, so two different neighbours could in principle compare equal.
- `Neighbor::same_attachment()` treats a missing Port VLAN ID as unknown, not as a change.

## Not checked

- 802.1AB Clauses 10 and 11 (management objects and the SNMP MIB): neither crate has them.
- 802.1AB Clause 6 (operation with IEEE 802.1X port access control).
- IEEE Std 802.1AX, which now defines the Link Aggregation TLV (IEEE 802.1 subtype 7). The
  crate decodes it with the layout of the deprecated IEEE 802.3 one.
- The fields of Power Via MDI beyond the first three (802.3 79.3.2.4 to 79.3.2.13) were checked
  against the text of Clause 79 in a public
  [contribution to IEEE P802.3da](https://grouper.ieee.org/groups/802/3/da/public/0125/SPMD_Potterf_LLDP_TLV_Proposals.docx),
  and not against the published standard. The builder has no method for a device that supplies power,
  or for a dual-signature one.
- LLDP-MED was checked against draft 07 of ANSI/TIA-1057, from August 2005, and not against the
  published standard. Its location, extended power and inventory TLVs come back undecoded, its MIB is
  left out, and nothing checks that a frame with LLDP-MED also has the TLVs it requires from
  802.1AB (9.2). A switch must send LLDP-MED TLVs only after it hears an LLDP-MED device (11.2): the
  agent has no such logic.
- The state diagrams for agreeing on power (802.3 33.6 and 145.5): the caller runs them.
