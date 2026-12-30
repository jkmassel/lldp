//! Tests of the agent, one rule at a time. Frames are built byte by byte, and each test sets the
//! clock itself. A test's name starts with its clause, if there is one (`c9_1_5` is clause 9.1.5).
use lldp_agent::lldp_wire::{ChassisId, PortId};
use lldp_agent::{Agent, Config, Link, Mode, Received, Stats};

const GROUP: [u8; 6] = lldp_agent::lldp_wire::NEAREST_BRIDGE;
const SWITCH: [u8; 6] = [0x54, 0x07, 0x7D, 0xC0, 0xDE, 0x9D];
const OTHER: [u8; 6] = [0x3C, 0x5C, 0xF1, 0xC0, 0xDE, 0x00];

fn tlv(kind: u8, value: &[u8]) -> Vec<u8> {
    [
        &((kind as u16) << 9 | value.len() as u16).to_be_bytes()[..],
        value,
    ]
    .concat()
}
/// A frame sent to `to`, with these chassis and port IDs, time to live and system name, and a Port
/// VLAN ID TLV if `vlan` is given.
fn frame(
    to: [u8; 6],
    chassis: [u8; 6],
    port: &[u8],
    ttl: u16,
    name: &[u8],
    vlan: Option<u16>,
) -> Vec<u8> {
    let mut f = [&to[..], &chassis, &[0x88, 0xCC]].concat();
    f.extend(tlv(1, &[&[4u8][..], &chassis].concat())); // chassis ID: a MAC address
    f.extend(tlv(2, &[&[5u8][..], port].concat())); // port ID: an interface name
    f.extend(tlv(3, &ttl.to_be_bytes()));
    f.extend(tlv(5, name));
    if let Some(v) = vlan {
        f.extend(tlv(
            127,
            &[&[0x00, 0x80, 0xC2, 0x01][..], &v.to_be_bytes()].concat(),
        ));
    } // IEEE 802.1 Port VLAN ID
    f.extend(tlv(0, &[]));
    f.resize(f.len().max(60), 0);
    f
}
fn switch(port: &[u8], vlan: Option<u16>) -> Vec<u8> {
    frame(GROUP, SWITCH, port, 120, b"LAB-SWITCH", vlan)
}
fn other(port: &[u8]) -> Vec<u8> {
    frame(GROUP, OTHER, port, 120, b"eero", None)
}

type Small = Agent<4>;
fn agent() -> Small {
    Agent::new(Config::DEFAULT)
}
/// The ports of the devices in the table, in its order.
fn ports<const N: usize>(a: &Agent<N>) -> Vec<String> {
    a.neighbors()
        .map(|e| String::from_utf8(e.neighbor.port_id.as_bytes().to_vec()).unwrap())
        .collect()
}
/// When frames went out, polling every 10 ms from `from` for `ms`, the link up.
fn sends<const N: usize>(a: &mut Agent<N>, from: u64, ms: u64) -> Vec<u64> {
    (from..from + ms)
        .step_by(10)
        .filter(|&t| a.poll(t, Link::Up))
        .collect()
}

#[test]
fn c9_2_5_22_the_ttl_to_send_is_the_interval_times_the_hold_and_one() {
    assert_eq!(Config::DEFAULT.ttl(), 121);
    assert_eq!(
        Config {
            tx_interval_s: 30_000,
            ..Config::DEFAULT
        }
        .ttl(),
        u16::MAX,
        "at most 65535"
    );
}

#[test]
fn c9_1_5_each_device_is_kept_by_its_msap_in_the_order_first_heard() {
    let mut a = agent();
    assert_eq!(a.receive(&switch(b"0/34", Some(5)), 0), Received::Inserted);
    assert_eq!(
        a.receive(&switch(b"0/40", Some(5)), 1),
        Received::Inserted,
        "the same chassis, another port: another MSAP"
    );
    assert_eq!(a.receive(&other(b"2"), 2), Received::Inserted);
    assert_eq!(ports(&a), ["0/34", "0/40", "2"]);
    // heard again, each keeps its place
    assert_eq!(a.receive(&switch(b"0/40", Some(5)), 3), Received::Refreshed);
    assert_eq!(ports(&a), ["0/34", "0/40", "2"]);
    assert_eq!((a.stats().frames_in, a.stats().inserts), (4, 3));
}

#[test]
fn c9_1_5_a_frame_replaces_what_the_device_said_before() {
    let mut a = agent();
    a.receive(&switch(b"0/34", Some(5)), 0);
    assert_eq!(
        a.receive(
            &frame(GROUP, SWITCH, b"0/34", 120, b"RENAMED", Some(5)),
            1000
        ),
        Received::Updated { vlan_moved: false }
    );
    assert_eq!(
        a.neighbors()
            .next()
            .unwrap()
            .neighbor
            .system_name
            .as_bytes(),
        b"RENAMED"
    );
    // a different TTL alone is no update
    assert_eq!(
        a.receive(
            &frame(GROUP, SWITCH, b"0/34", 60, b"RENAMED", Some(5)),
            2000
        ),
        Received::Refreshed
    );
}

#[test]
fn a_port_vlan_that_changes_is_a_move_and_one_left_out_is_not() {
    let mut a = agent();
    a.receive(&switch(b"0/34", Some(5)), 0);
    assert_eq!(
        a.receive(&switch(b"0/34", Some(7)), 1),
        Received::Updated { vlan_moved: true }
    );
    // without the VLAN: an update (what it says is different), not a move...
    assert_eq!(
        a.receive(&switch(b"0/34", None), 2),
        Received::Updated { vlan_moved: false }
    );
    assert_eq!(
        (
            a.neighbors().next().unwrap().neighbor.port_vlan,
            a.neighbors().next().unwrap().port_vlan
        ),
        (None, Some(7)),
        "as sent, and as last known"
    );
    // ...and a later move is still noticed: the next VLAN is compared with the last one known
    assert_eq!(
        a.receive(&switch(b"0/34", Some(7)), 3),
        Received::Updated { vlan_moved: false }
    );
    a.receive(&switch(b"0/34", None), 4);
    assert_eq!(
        a.receive(&switch(b"0/34", Some(5)), 5),
        Received::Updated { vlan_moved: true }
    );
}

#[test]
fn c9_2_7_5_an_entry_ages_out_when_its_time_to_live_runs_out() {
    let mut a = agent();
    a.receive(&switch(b"0/34", None), 3000); // good for 120 s from 3 s
    a.poll(122_999, Link::Up);
    assert_eq!(a.len(), 1, "gone early");
    a.poll(123_000, Link::Up);
    assert_eq!((a.len(), a.stats().ageouts), (0, 1));
    // each frame starts its time to live again
    a.receive(&frame(GROUP, SWITCH, b"0/34", 10, b"", None), 200_000);
    a.receive(&frame(GROUP, SWITCH, b"0/34", 10, b"", None), 205_000);
    a.poll(214_999, Link::Up);
    assert_eq!(a.len(), 1);
    a.poll(215_000, Link::Up);
    assert!(a.is_empty());
    // and heard after that, it is new: the table has forgotten it
    assert_eq!(
        a.receive(&switch(b"0/34", None), 216_000),
        Received::Inserted
    );
}

#[test]
fn c8_5_4_a_ttl_of_zero_deletes_the_device_at_once() {
    let mut a = agent();
    a.receive(&switch(b"0/34", None), 0);
    a.receive(&other(b"2"), 0);
    assert_eq!(
        a.receive(&frame(GROUP, SWITCH, b"0/34", 0, b"", None), 10),
        Received::Shutdown { known: true }
    );
    assert_eq!((ports(&a), a.stats().deletes), (vec!["2".to_string()], 1));
    // one from a device never heard changes nothing
    assert_eq!(
        a.receive(&frame(GROUP, SWITCH, b"0/99", 0, b"", None), 20),
        Received::Shutdown { known: false }
    );
    assert_eq!((a.len(), a.stats().deletes), (1, 1));
    // back again, it is new
    assert_eq!(a.receive(&switch(b"0/34", None), 30), Received::Inserted);
    assert_eq!(ports(&a), ["2", "0/34"]);
}

#[test]
fn c9_1_4_a_full_table_keeps_those_it_has_and_counts_the_rest() {
    let mut a = agent();
    for p in ["a", "b", "c", "d"] {
        assert_eq!(a.receive(&other(p.as_bytes()), 0), Received::Inserted);
    }
    assert_eq!(a.receive(&other(b"e"), 0), Received::Dropped);
    assert_eq!(
        (ports(&a), a.stats().drops),
        (
            vec!["a", "b", "c", "d"]
                .into_iter()
                .map(String::from)
                .collect::<Vec<_>>(),
            1
        )
    );
    // when one goes, there is room
    a.receive(&frame(GROUP, OTHER, b"b", 0, b"", None), 1);
    assert_eq!(a.receive(&other(b"e"), 2), Received::Inserted);
    assert_eq!(ports(&a), ["a", "c", "d", "e"]);
}

#[test]
fn c7_4_frames_not_to_the_nearest_bridge_address_are_passed_over() {
    let mut a = agent();
    assert_eq!(
        a.receive(&frame([0xFF; 6], OTHER, b"2", 120, b"", None), 0),
        Received::NotForUs
    );
    assert_eq!(
        a.receive(
            &frame(
                lldp_agent::lldp_wire::NEAREST_CUSTOMER_BRIDGE,
                SWITCH,
                b"0/34",
                120,
                b"",
                None
            ),
            0
        ),
        Received::NotForUs
    );
    assert!(a.is_empty());
    assert_eq!((a.stats().frames_not_for_us, a.stats().frames_in), (2, 0));
}

#[test]
fn c9_2_7_7_a_frame_the_standard_refuses_leaves_the_table_alone() {
    let mut a = agent();
    a.receive(&switch(b"0/34", Some(5)), 0);
    let good = switch(b"0/34", Some(7));
    let ttl = good
        .windows(4)
        .position(|w| w == [0x06, 0x02, 0x00, 0x78])
        .unwrap();
    let mut broken = good[..ttl + 4].to_vec();
    broken.extend_from_slice(&[0x0E, 0x02, 0x00, 0x04]); // a capabilities TLV of two bytes
    broken.resize(60, 0);
    assert!(matches!(a.receive(&broken, 1), Received::Invalid(_)));
    assert!(
        matches!(a.receive(&good[..13], 2), Received::Invalid(_)),
        "too short to be a frame"
    );
    assert_eq!(
        (
            a.neighbors().next().unwrap().port_vlan,
            a.stats().frames_in_errors
        ),
        (Some(5), 2)
    );
}

#[test]
fn c9_2_5_7_a_frame_every_thirty_seconds() {
    let mut a = agent();
    assert_eq!(sends(&mut a, 0, 95_000), [0, 30_000, 60_000, 90_000]);
    assert_eq!(a.stats().frames_out, 4);
}

#[test]
fn c9_1_6_nothing_goes_out_over_a_link_that_is_down_and_the_table_stands_until_it_ages() {
    let mut a = agent();
    a.receive(&switch(b"0/34", None), 0);
    assert!(!(0..40_000).step_by(10).any(|t| a.poll(t, Link::Down)));
    assert_eq!((a.stats().frames_out, a.len()), (0, 1));
    a.poll(121_000, Link::Down);
    assert!(a.is_empty(), "aged out all the same");
}

#[test]
fn c9_1_6_when_the_link_comes_up_the_table_is_cleared_and_a_frame_goes_at_once() {
    let mut a = agent();
    a.receive(&switch(b"0/34", None), 0);
    sends(&mut a, 0, 5000); // (the fast start)
    a.link_up();
    assert!(a.is_empty());
    assert_eq!(
        sends(&mut a, 5000, 40_000),
        [5000, 35_000],
        "at once, then every thirty seconds"
    );
}

#[test]
fn c9_2_5_18_a_new_neighbour_gets_four_frames_a_second_apart() {
    let mut a = agent();
    sends(&mut a, 0, 7000);
    a.receive(&switch(b"0/34", None), 7005);
    assert_eq!(
        sends(&mut a, 7010, 40_000),
        [7010, 8010, 9010, 10_010, 40_010]
    );
    // the same one heard again is not new
    a.receive(&switch(b"0/34", None), 41_000);
    assert_eq!(sends(&mut a, 41_000, 5000), Vec::<u64>::new());
}

#[test]
fn figure_9_3_a_fast_start_under_way_is_left_to_run_its_course() {
    let mut a = agent();
    sends(&mut a, 0, 7000);
    a.receive(&switch(b"0/34", None), 7005);
    let mut out = sends(&mut a, 7010, 1500);
    // a second neighbour, mid-way: a frame at once, but the count goes on from where it was
    a.receive(&other(b"2"), 8515);
    out.extend(sends(&mut a, 8520, 31_500));
    assert_eq!(
        out,
        [7010, 8010, 8520, 9520, 39_520],
        "four in all, and then thirty seconds after the last"
    );
}

#[test]
fn c9_2_5_16_never_more_than_five_frames_in_a_burst_and_one_earned_a_second() {
    let mut a = agent();
    let mut out = vec![];
    for t in (0..10_000).step_by(10) {
        a.local_changed();
        if a.poll(t, Link::Up) {
            out.push(t);
        }
    }
    assert_eq!(out[..5], [0, 10, 20, 30, 40], "five at once");
    assert_eq!(
        out[5..],
        [1000, 2000, 3000, 4000, 5000, 6000, 7000, 8000, 9000],
        "then one a second"
    );
    // when little is sent the credit comes back, but never to more than five
    let idle = (10_000..70_000)
        .step_by(10)
        .filter(|&t| a.poll(t, Link::Up))
        .count();
    let burst = (70_000..70_050)
        .step_by(10)
        .filter(|&t| {
            a.local_changed();
            a.poll(t, Link::Up)
        })
        .count();
    assert_eq!((idle, burst), (2, 5));
    // a poll several seconds after the last one adds all the credit at once
    let mut b = agent();
    for t in 0..5 {
        b.local_changed();
        b.poll(t, Link::Up);
    }
    assert!(
        !{
            b.local_changed();
            b.poll(5, Link::Up)
        },
        "spent"
    );
    b.poll(9_000, Link::Up);
    let again = (0..6)
        .filter(|_| {
            b.local_changed();
            b.poll(9_001, Link::Up)
        })
        .count();
    assert_eq!(
        again, 4,
        "five earned, one of them spent on the poll at 9 s"
    );
}

#[test]
fn c9_1_1_c_a_local_change_sends_a_frame_at_once() {
    let mut a = agent();
    sends(&mut a, 0, 5000);
    a.local_changed();
    assert_eq!(
        sends(&mut a, 5000, 31_000),
        [5000, 35_000],
        "at once, and thirty seconds counted from it"
    );
}

#[test]
fn an_agent_fits_in_a_static_and_a_large_one_costs_its_table_and_nothing_more() {
    static _A: Agent<8> = Agent::new(Config::DEFAULT);
    static _B: Agent<8, 64> = Agent::new(Config::DEFAULT);
    let size = core::mem::size_of::<Agent<8>>();
    assert!(size < 8 * core::mem::size_of::<lldp_agent::Entry>() + 160);
    // the sizes the documentation gives
    assert!((10_500..11_500).contains(&size), "{size}");
    let size = core::mem::size_of::<Agent<8, 64>>();
    assert!((3350..3450).contains(&size), "{size}");
}

#[test]
fn c9_2_7_5_the_agent_keeps_all_text_or_as_much_as_asked() {
    let (mut all, mut cut): (Agent<4>, Agent<4, 64>) =
        (Agent::new(Config::DEFAULT), Agent::new(Config::DEFAULT));
    let mut name = [b'n'; 255];
    let first = frame(GROUP, SWITCH, b"0/1", 120, &name, None);
    assert_eq!(all.receive(&first, 0), Received::Inserted);
    assert_eq!(cut.receive(&first, 0), Received::Inserted);
    let kept = all.neighbors().next().unwrap().neighbor.system_name;
    assert_eq!(kept.as_bytes(), name);
    let kept = cut.neighbors().next().unwrap().neighbor.system_name;
    assert_eq!(kept.as_bytes(), &name[..64]);
    // a change to the last byte is noticed only where that byte is kept
    name[254] = b'x';
    let changed = frame(GROUP, SWITCH, b"0/1", 120, &name, None);
    let updated = Received::Updated { vlan_moved: false };
    assert_eq!(all.receive(&changed, 1), updated);
    assert_eq!(cut.receive(&changed, 1), Received::Refreshed);
    // port IDs that differ only after the limit are still two neighbours
    let mut port = [b'p'; 100];
    cut.receive(&frame(GROUP, SWITCH, &port, 120, b"", None), 2);
    port[99] = b'q';
    let other = frame(GROUP, SWITCH, &port, 120, b"", None);
    assert_eq!(cut.receive(&other, 2), Received::Inserted);
}

#[test]
fn c9_2_5_16_the_link_coming_up_restores_the_transmit_credit() {
    let mut a = agent();
    let burst = |a: &mut Small| {
        (0..10)
            .filter(|&t| {
                a.local_changed();
                a.poll(t, Link::Up)
            })
            .count()
    };
    assert_eq!(burst(&mut a), 5, "all the credit there is");
    assert_eq!(burst(&mut a), 0, "none left");
    a.link_up();
    assert_eq!(burst(&mut a), 5, "restored");
}

#[test]
fn c9_1_6_poll_sees_the_link_come_up_and_forgets_who_was_on_the_old_one() {
    let mut a = agent();
    a.receive(&switch(b"old", None), 0);
    let announced = sends(&mut a, 0, 5000).len() as u32;
    assert!(!a.poll(6000, Link::Down));
    assert_eq!(a.len(), 1, "the entry stays while the link is down");
    assert!(a.poll(7000, Link::Up), "a frame is due at once");
    assert!(a.is_empty());
    assert_eq!(a.stats().frames_out, announced + 1);
    assert_eq!(sends(&mut a, 7010, 40_000), [37_000], "and no fast start");
}

#[test]
fn c9_1_6_a_neighbour_heard_on_the_new_link_before_the_poll_that_sees_it_is_kept() {
    let mut a = agent();
    a.receive(&switch(b"old", None), 0);
    a.poll(1000, Link::Down);
    a.poll(1500, Link::Down);
    a.receive(&switch(b"new", None), 2000);
    assert!(a.poll(2000, Link::Up));
    assert_eq!(ports(&a), ["new"]);
    // its fast start: three more, a second apart
    assert_eq!(sends(&mut a, 2010, 10_000), [3000, 4000, 5000]);

    // the same with link_up, called before the frame is passed on
    a.poll(20_000, Link::Down);
    a.link_up();
    a.receive(&switch(b"newer", None), 20_500);
    a.poll(20_500, Link::Up);
    assert_eq!(ports(&a), ["newer"]);
}

#[test]
fn a_link_that_is_up_from_the_start_or_only_busy_clears_nothing() {
    let mut a = agent();
    a.receive(&switch(b"0/34", None), 0);
    // busy: nothing goes out, the frame stays due, and the table ages
    assert!(!a.poll(0, Link::Busy));
    assert_eq!((a.len(), a.stats().frames_out), (1, 0));
    assert!(a.poll(10, Link::Up));
    assert!(!a.poll(20, Link::Busy));
    assert_eq!(a.len(), 1);
    a.poll(200_000, Link::Busy);
    assert_eq!((a.len(), a.stats().ageouts), (0, 1));
}

#[test]
fn a_link_that_comes_up_busy_has_come_up() {
    let mut a = agent();
    a.receive(&switch(b"0/34", None), 0);
    a.poll(100, Link::Down);
    assert!(!a.poll(200, Link::Busy));
    assert!(a.is_empty());
    assert!(a.poll(300, Link::Up), "due since it came up");
}

#[test]
fn c9_1_6_a_neighbour_heard_on_the_new_link_is_new_even_if_it_was_known() {
    // the fast start on the old link finished, cut short, or not begun
    for before in [&[0, 1000, 2000, 3000][..], &[0, 1000], &[]] {
        for port in [&b"same"[..], b"other"] {
            let mut a = agent();
            a.receive(&switch(b"same", Some(5)), 0);
            for &t in before {
                assert!(a.poll(t, Link::Up));
            }
            a.poll(5000, Link::Down);
            assert_eq!(a.receive(&switch(port, Some(7)), 8000), Received::Inserted);
            assert_eq!(
                sends(&mut a, 8000, 20_000),
                [8000, 9000, 10_000, 11_000],
                "{before:?} {port:?}"
            );
            assert_eq!(ports(&a), [std::str::from_utf8(port).unwrap()]);
            assert_eq!(a.neighbors().next().unwrap().first_heard_ms, 8000);
        }
    }
}

#[test]
fn c9_1_6_a_table_full_of_the_old_link_has_room_for_the_new_one() {
    let mut a: Agent<1> = Agent::new(Config::DEFAULT);
    a.receive(&switch(b"old", None), 0);
    assert_eq!(a.receive(&switch(b"new", None), 1), Received::Dropped);
    a.poll(1000, Link::Down);
    assert_eq!(a.receive(&switch(b"new", None), 2000), Received::Inserted);
    assert_eq!(a.receive(&switch(b"newer", None), 2001), Received::Dropped);
    a.poll(3000, Link::Up);
    assert_eq!(ports(&a), ["new"]);
}

#[test]
fn c9_1_6_the_link_went_down_at_the_first_poll_that_said_so() {
    // a frame passed on in the same millisecond is from the old link
    let mut a = agent();
    a.receive(&switch(b"0/34", None), 1000);
    a.poll(1000, Link::Down);
    assert_eq!(a.receive(&switch(b"0/34", None), 1000), Received::Refreshed);
    a.poll(2000, Link::Up);
    assert!(a.is_empty());
    // one that comes between two polls that say down is from the new one
    a.poll(3000, Link::Down);
    a.receive(&switch(b"0/34", None), 3500);
    a.poll(4000, Link::Down);
    a.poll(5000, Link::Up);
    assert_eq!(a.len(), 1);
    // link_up has seen the link come up: the next poll has nothing left to do
    a.poll(6000, Link::Down);
    a.link_up();
    a.receive(&switch(b"0/34", None), 6000);
    a.poll(6000, Link::Up);
    assert_eq!(a.len(), 1);
}

#[test]
fn c9_2_5_16_poll_restores_the_transmit_credit_when_the_link_comes_up() {
    let mut a = agent();
    let burst = |a: &mut Small| {
        (0..10)
            .filter(|&t| {
                a.local_changed();
                a.poll(t, Link::Up)
            })
            .count()
    };
    assert_eq!((burst(&mut a), burst(&mut a)), (5, 0));
    a.poll(10, Link::Down);
    assert_eq!(burst(&mut a), 5);
}

#[test]
fn c9_1_6_frames_that_come_while_the_link_is_said_to_be_down() {
    let mut a = agent();
    a.receive(&switch(b"0/1", None), 0);
    a.receive(&switch(b"0/2", None), 0);
    a.poll(1000, Link::Down);
    // heard in the same millisecond, still from the old link, so new when heard later
    assert_eq!(a.receive(&switch(b"0/1", None), 1000), Received::Refreshed);
    assert_eq!(a.receive(&switch(b"0/1", None), 2000), Received::Inserted);
    // and new only once
    assert_eq!(a.receive(&switch(b"0/1", None), 2001), Received::Refreshed);
    // another device takes a free place, and the one from the old link stays
    assert_eq!(a.receive(&switch(b"0/3", None), 2002), Received::Inserted);
    assert_eq!(ports(&a), ["0/2", "0/1", "0/3"]);
    // one from the old link that stops is a device that was known
    let stops = frame(GROUP, SWITCH, b"0/2", 0, b"LAB-SWITCH", None);
    assert_eq!(a.receive(&stops, 2003), Received::Shutdown { known: true });
    assert_eq!(
        (ports(&a), a.stats().deletes),
        (vec!["0/1".into(), "0/3".into()], 1)
    );
}

#[test]
fn c9_2_5_18_there_is_no_fast_start_for_a_device_that_is_gone_when_the_link_comes_up() {
    let mut a = agent();
    a.poll(1000, Link::Down);
    assert_eq!(a.receive(&switch(b"0/34", None), 1000), Received::Inserted);
    assert_eq!(sends(&mut a, 5000, 20_000), [5000]);
    assert!(a.is_empty());
}

fn with_mode(mode: Mode) -> Small {
    Agent::new(Config {
        mode,
        ..Config::DEFAULT
    })
}

#[test]
fn c9_2_5_an_agent_that_only_sends_ignores_every_frame() {
    let mut a = with_mode(Mode::SendOnly);
    let stops = frame(GROUP, SWITCH, b"0/34", 0, b"LAB-SWITCH", None);
    for f in [&switch(b"0/34", None), &stops, &vec![0; 5]] {
        assert_eq!(a.receive(f, 0), Received::NotReceiving);
    }
    assert!(a.is_empty());
    assert_eq!(*a.stats(), Stats::default());
    // no fast start, and the usual interval
    assert_eq!(sends(&mut a, 0, 61_000), [0, 30_000, 60_000]);
    a.local_changed();
    assert_eq!(sends(&mut a, 61_000, 1000), [61_000]);
}

#[test]
fn c9_2_5_an_agent_that_only_receives_never_sends() {
    let mut a = with_mode(Mode::ReceiveOnly);
    assert_eq!(a.receive(&switch(b"0/34", None), 0), Received::Inserted);
    a.local_changed();
    assert!(sends(&mut a, 0, 119_000).is_empty());
    a.poll(119_000, Link::Down);
    assert_eq!(a.len(), 1);
    // its table still ages, and is still cleared when the link comes up
    assert!(!a.poll(120_000, Link::Down));
    assert_eq!((a.len(), a.stats().ageouts), (0, 1));
    a.receive(&switch(b"0/34", None), 120_000);
    assert!(!a.poll(121_000, Link::Up));
    assert_eq!((a.len(), a.stats().frames_out), (1, 0));
    a.poll(122_000, Link::Down);
    assert!(!a.poll(123_000, Link::Up));
    assert!(a.is_empty());
}

#[test]
fn our_own_frames_are_ignored() {
    let mut a = agent();
    // without our IDs, the agent can't tell
    assert_eq!(a.receive(&switch(b"0/1", None), 0), Received::Inserted);
    a.receive(&switch(b"0/2", None), 0);
    // once it has them, the entry goes, and another port of the same device stays
    a.set_own_id(ChassisId::Mac(SWITCH), PortId::InterfaceName(b"0/1"));
    assert_eq!(ports(&a), ["0/2"]);
    assert_eq!(a.receive(&switch(b"0/1", None), 1), Received::OwnFrame);
    let stops = frame(GROUP, SWITCH, b"0/1", 0, b"LAB-SWITCH", None);
    assert_eq!(a.receive(&stops, 1), Received::OwnFrame);
    assert_eq!(a.receive(&switch(b"0/2", None), 1), Received::Refreshed);
    // the same port ID from another device is a neighbour
    assert_eq!(a.receive(&other(b"0/1"), 1), Received::Inserted);
    assert_eq!((a.stats().inserts, a.stats().frames_in), (3, 6));
    // the link coming up doesn't make it forget, and a new ID replaces the old one
    a.link_up();
    assert_eq!(a.receive(&switch(b"0/1", None), 2), Received::OwnFrame);
    a.set_own_id(ChassisId::Mac(SWITCH), PortId::InterfaceName(b"0/2"));
    assert_eq!(a.receive(&switch(b"0/1", None), 3), Received::Inserted);
}

#[test]
fn our_own_frames_cause_no_fast_start() {
    let mut a = agent();
    a.set_own_id(ChassisId::Mac(SWITCH), PortId::InterfaceName(b"0/1"));
    assert!(a.poll(0, Link::Up));
    a.receive(&switch(b"0/1", None), 1);
    assert_eq!(sends(&mut a, 10, 30_000), [30_000]);
}

#[test]
fn an_lldp_med_endpoint_begins_a_fast_start_when_the_link_comes_up() {
    let config = Config {
        fast_start_on_link_up: true,
        ..Config::DEFAULT
    };
    // TIA-1057 11.3.1: at the start, and after each loss of link
    let mut a: Small = Agent::new(config);
    assert_eq!(sends(&mut a, 0, 35_000), [0, 1000, 2000, 3000, 33_000]);
    assert!(!a.poll(40_000, Link::Down));
    let again = [50_000, 51_000, 52_000, 53_000, 83_000];
    assert_eq!(sends(&mut a, 50_000, 35_000), again);
    a.link_up();
    let again = [90_000, 91_000, 92_000, 93_000, 123_000];
    assert_eq!(sends(&mut a, 90_000, 35_000), again);
    // a link that was down at the start
    let mut a: Small = Agent::new(config);
    assert!(!a.poll(0, Link::Down));
    assert_eq!(sends(&mut a, 5000, 9000), [5000, 6000, 7000, 8000]);
    // the switch is heard during it: one more frame at once, and the count goes on
    let mut a: Small = Agent::new(config);
    assert_eq!(sends(&mut a, 0, 1500), [0, 1000]);
    a.receive(&switch(b"1", None), 1500);
    assert_eq!(sends(&mut a, 1500, 9000), [1500, 2500]);
    // off by default
    assert_eq!(sends(&mut agent(), 0, 35_000), [0, 30_000]);
}
