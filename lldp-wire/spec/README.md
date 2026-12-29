# The standard, and how the crate measures up

`tests/spec.rs` checks the crate against IEEE Std 802.1AB-2016 clause by clause, and against
the two documents that define the IEEE 802.1 and IEEE 802.3 TLVs. This page says where the text
came from, which test covers which rule, how the agent follows Clause 9, and what was not
checked. Every test passes.

## Sources

- IEEE Std 802.1AB-2016: LLDP itself, the current edition.
- IEEE Std 802.1Q-2022, Annex D: the IEEE 802.1 TLVs.
- IEEE Std 802.3-2022, Clause 79: the IEEE 802.3 TLVs.

They are IEEE's copyright and are not in the repository; `.gitignore` here keeps local copies out
of it.

802.1AB-2016 cites the 2014 and 2012 editions of those two documents by date; the tests use the
2022 ones, which are what current equipment follows.

Figure D-5 of IEEE Std 802.1Q-2022 (VID Usage Digest) is printed as a copy of Figure D-4. The
text around it says the digest is a CRC-32, so the test takes it to be four octets.

## An open reading: extra octets in a fixed-length TLV

802.1AB-2005 said that octets beyond a TLV's fields are ignored. The 2016 edition dropped that
sentence and added 9.2.7.7.2 d): a TLV is discarded if "the TLV information string length is
greater than the maximum permitted length … as specified for that TLV". Read strictly, a Port
VLAN ID TLV of 7 octets (the figure says 6) would be discarded.

The crate applies d) to the basic TLVs, whose lengths 802.1AB itself fixes, and keeps the 2005
rule for the IEEE 802.1 and IEEE 802.3 ones, reading the fields it knows from the front
(`octets_beyond_the_fields_…`). The reason is that those TLVs are extended by lengthening them:
Power Via MDI has grown from 7 octets to 12 to 29, and 802.3 79.3.7.1 says of its own TLV that
additional octets shall be ignored. Discarding on length would drop a neighbour's PVID or PoE
state the day a later edition appends a field.

## The crate, rule by rule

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
| 8.5.9, Figure 8-11 | Management address fields and bounds (9 to 167 octets); the builder's IPv4 form; a MAC address as family 6 | `c8_5_9_management_…`, `c8_5_9_the_builder_…` |
| 8.6.1, Figure 8-12 | Organizationally specific TLV layout, 507-octet limit | `c8_6_1_…` |
| 9.2.7.7.1 f), g) | Reserved types and unknown OUIs are assumed valid and handed back whole | `c9_2_7_7_1_f_g_…` |
| 9.2.5.22, Figure 9-1 | txTTL = min(65535, msgTxInterval × msgTxHold + 1): 121 s by default | `c9_2_5_22_…` |
| 9.2.7.7.2 a) | A second Chassis ID, Port ID or TTL TLV discards the LLDPDU | `c9_2_7_7_2_a_…` |
| 9.2.7.7.2 b) | A TLV shorter than its fields discards the LLDPDU | `c9_2_7_7_2_b_…discards_the_lldpdu` |
| 9.2.7.7.2 d) | A TLV with a field longer than its format allows is discarded alone (text over 255 octets, capabilities over 4, OID over 128) | `c9_2_7_7_2_d_…` |
| 9.2.7.7.2 e) | An optional TLV running past the end of the frame is discarded; the TLVs before it are passed up | `c9_2_7_7_2_e_an_optional_…` |
| 9.2.7.7.1 c) 3) i) | A TTL of zero ends validation: the shutdown is honoured whatever follows | `c9_2_7_7_1_c_validation_stops_…` |
| 8.5.9.9 f) | A Management Address TLV of the wrong length is ignored and processing of the LLDPDU ends | `c8_5_9_9_f_…` |
| 8.5.8.3 | Enabled capabilities not among system capabilities: the TLV is in error and discarded | `c8_5_8_3_…` |
| 9.2.7.7.1 a) 3), b) 3) | The neighbour is identified by its whole chassis ID and port ID | `c9_2_7_7_1_the_msap_identifier_…` |
| 8.2 b) | A VLAN name is matched to the Port VLAN ID whichever comes first | `c8_2_b_a_vlan_name_…` |
| 8.2 | An LLDPDU over 1500 octets is not built | `c8_2_an_lldpdu_over_1500_…` |
| 8.5.2.4, 8.5.3.4, 8.5.4.2, 8.5.6.3, 8.5.7.3, 8.5.8.3, 8.5.9.9 d) | One each of Chassis ID, Port ID, TTL, System Name, System Description and System Capabilities; no management address twice | `c8_5_tlvs_an_lldpdu_may_hold_only_once_…` |
| 9.1.2.2, 9.2.7.3 | A shutdown LLDPDU holds only the mandatory TLVs (and End) | `c9_2_7_3_a_shutdown_lldpdu_with_optional_…` |
| 802.1Q D.2.1 | Port VLAN ID; 0 means unknown; a reserved value (4095) is reported as sent | `q_d2_1_…` (two tests) |
| 802.1Q D.2.2 | Port And Protocol VLAN ID; reserved flag bits ignored; enabled-but-not-supported or a PPVID over 4094 is an error | `q_d2_2_…`, `q_d2_2_3_…` |
| 802.1Q D.2.3 | VLAN Name of 0 to 32 octets; several per LLDPDU | `q_d2_3_vlan_name` |
| 802.1Q D.2.4 | Protocol Identity | `q_d2_4_…` |
| 802.1Q Figure D-3, 802.1AB 9.2.7.7.2 d) | A VLAN name over 32 octets: the TLV is discarded, the LLDPDU kept | `q_d2_3_a_vlan_name_over_32_…` |
| 802.1Q D.1, D.2.5, D.2.6 | The basic set is supported whole: VID Usage Digest and Management VID are decoded | `q_d2_5_d2_6_…` |
| 802.1Q Table D-1 | The congestion notification, DCBX and EVB sets are not claimed and come back undecoded | `q_d1_…` |
| 802.3 79.1.1 | Frames padded to 60 octets; LLDPDU at most 1500 | `e79_1_1_…` |
| 802.3 79.3.1 | MAC/PHY Configuration/Status, bit order of the advertised capabilities; an all-zero TLV is valid | `e79_3_1_…` (two tests) |
| 802.3 79.3.2 | Power Via MDI of 7, 12 or 29 octets; only the port class bit is defined for both ends | `e79_3_2_…` |
| 802.3 79.3.3 | Link Aggregation (deprecated) | `e79_3_3_…` |
| 802.3 79.3.4 | Maximum Frame Size: 1518, 1522 or 2000; other values are reported as sent | `e79_3_4_…` (two tests) |
| 802.3 Table 79-1, 79.5.3 | EEE, EEE fast wake, Additional Ethernet Capabilities and Power Via MDI Measurements are optional and come back undecoded | `e79_3_tlvs_…` |

## The agent, read against Clause 9

The neighbour table and the timing of what is sent are [`lldp-agent`](../../lldp-agent)'s, tested
rule by rule in its `tests/agent.rs`. What goes into your own frame (constant chassis and port IDs,
8.5.2 and 8.5.3; a management address, 8.5.9.4) is yours to give `Builder`.

| Clause | The standard | The agent |
| --- | --- | --- |
| 7.4 a), 9.2.5.9 | An agent takes only frames addressed to its own LLDP address | Frames to any other destination are counted and dropped |
| 9.2.5.7, 9.2.5.22 | 30 s interval, TTL 121 s | As required |
| 9.1.1 c) | Transmit at once on a local change | On `local_changed`, and when the link comes up |
| Figure 9-3, 9.2.5.18, 9.2.5.19 | A new neighbour starts four transmissions one second apart, the first at once | As required: a running count is left alone when another neighbour appears mid-way |
| Figure 9-3, 9.2.5.16, 9.2.5.17 | A credit of at most five frames, refilled one a second | As required: restored to five when the link comes up |
| 9.1.5, 9.2.7.5 | A neighbour's information is replaced whole by each LLDPDU and aged out after its TTL | As required |
| 8.5.4 b) | A TTL of zero deletes the neighbour | As required |
| 9.1.6, Figure 9-2 | After a link failure the information stays until it ages out; it is cleared when the port comes back | As required |
| 9.1.4 | Too many neighbours: the choice of what to discard is the implementation's | `Agent<N>` keeps `N`; a device heard with all of them current is not taken in, and is counted |
| 9.2.5 | `adminStatus`, `reinitDelay` | Not kept: the agent always sends and receives. To stop, the caller sends a frame with a TTL of zero and stops polling |
| 9.2.5.21 | `tooManyNeighborsTimer` | Not kept: a device dropped for want of room is taken in as soon as there is room |

Two things the crate does that the standard doesn't speak to:

- `Neighbor::same_port()` compares a 64-bit hash of the whole chassis and port IDs, so two
  different neighbours could in principle compare equal.
- `Neighbor::same_attachment()` treats a missing Port VLAN ID as unknown, not as a change.

## Not checked

- 802.1AB Clauses 10 and 11 (management objects and the SNMP MIB): neither crate has them.
- 802.1AB Clause 6 (operation with IEEE 802.1X port access control).
- IEEE Std 802.1AX, which now defines the Link Aggregation TLV (IEEE 802.1 subtype 7). The
  crate decodes it with the layout of the deprecated IEEE 802.3 one.
- The fields of Power Via MDI beyond the first three (802.3 79.3.2.4 onward): the crate hands
  them back as `more`.
