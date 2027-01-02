use keenflow::{
    adaptive::{Classifier, Signal},
    input, Counters, Frame, Point,
};
use Signal::*;

const M: u64 = 1024 * 1024;
fn socket(id: u32, tx: u64, up: u64, rx: u64) -> Point {
    Point {
        id,
        server: id,
        totals: Counters {
            tx,
            up: Some(up),
            rx,
        },
        ..Default::default()
    }
}

fn feed(c: &mut Classifier, t: u64, rows: &[Point]) -> Vec<(u32, Signal, u64)> {
    let mut ev = vec![];
    c.sample(
        &Frame {
            ms: t,
            rows: rows.to_vec(),
            ..Default::default()
        },
        |n| {
            ev.push((n.id, n.signal, n.age));
        },
    );
    ev
}

#[test]
fn ordinary_idle_recovery_is_one_episode_not_a_protocol_change() {
    // Anonymized deltas of the no-capture trace. Time zero is the first
    // outbound request, not the last bulk transfer on another connection.
    let changes = [
        (0, 4, 2895, 202),
        (7, 7, 3095, 309),
        (8, 11, 5960, 663),
        (16, 13, 6090, 721),
        (18, 17, 8958, 923),
        (26, 19, 9088, 981),
        (27, 51, 13828, 33129),
        (28, 360, 20807, 2262405),
    ];
    let mut c = Classifier::default();
    let mut p = socket(1, 0, 0, M);
    p.port = Some(1);
    feed(&mut c, 0, &[p]);
    let mut events = vec![];
    for i in 0..=28 {
        if let Some(&(_, tx, up, rx)) = changes.iter().find(|row| row.0 == i) {
            p.totals = socket(1, tx, up, M + rx).totals;
        }
        c.sample(
            &Frame {
                ms: 1000 * (i + 1),
                rows: vec![p],
                ..Frame::default()
            },
            |n| events.push((n.signal, n.age, n.bytes)),
        );
    }
    assert_eq!(
        events,
        [
            (SmallReplies, 1000, 202),
            (RetryWait, 9000, 663),
            (RetryWait, 19000, 923),
            (Resumed, 27000, 33129)
        ]
    );
}

#[test]
fn repeats_after_idle_but_not_one_keepalive_or_an_early_reply() {
    for (repeat, reply) in [(true, false), (false, false), (true, true)] {
        let mut c = Classifier::default();
        let point = |n: u64, delta| Point {
            port: Some(21),
            ..socket(1, 10 + n, 9000 + n * 268, M + delta)
        };
        for i in 0..=40 {
            feed(&mut c, i * 1000, &[point(0, 0)]);
        }
        assert_eq!(
            feed(&mut c, 41000, &[point(1, 0)]),
            [(1, PortReused, 41000)]
        );
        let last = point(if repeat { 3 } else { 1 }, if reply { 127 } else { 0 });
        let e = feed(&mut c, 41200, &[last]);
        assert_eq!(e.contains(&(1, NoReply, 200)), repeat && !reply);
        assert!(feed(&mut c, 42000, &[last]).is_empty());
    }
}

#[test]
fn router_input_deduplicates_but_never_guesses_ports() {
    let rows = "B 10 501\nV 3 phone S7 udp 1 10\nC 10 3 4 25\nU 10 3 500\n";
    for tuples in [false, true] {
        let data = format!("{rows}C 10 3 4 25\nU 10 3 500\n");
        input::samples(data.as_bytes(), tuples, |f| {
            assert_eq!(f.rows.len(), 1);
            assert_eq!(f.rows[0].port, tuples.then_some(3));
        })
        .unwrap();
    }
    for suffix in [
        "C 10 3 4 17",
        "U 10 3 600",
        "B 9 502",
        "U 11 3 500",
        "V 3 phone S7 udp 1 10",
    ] {
        assert!(input::samples(format!("{rows}{suffix}").as_bytes(), true, |_| {}).is_err());
    }
}

#[test]
fn idle_is_not_a_stall_and_a_new_flow_id_is_not_a_new_port() {
    for (a, b, changed) in [
        (Some(3), Some(4), true),
        (Some(3), Some(3), false),
        (None, Some(3), false),
        (Some(3), None, false),
    ] {
        let mut c = Classifier::default();
        let old = Point {
            server: 2,
            port: a,
            ..socket(1, 10, 5300, M)
        };
        let new = |n| Point {
            server: 2,
            port: b,
            ..socket(2, n, n * 268, 0)
        };
        for i in 0..=32 {
            assert!(feed(&mut c, i * 1000, &[old]).is_empty());
        }
        let e = feed(&mut c, 33000, &[new(4), old]);
        assert_eq!(e.contains(&(2, PortChanged, 33000)), changed);
        assert!(feed(&mut c, 34000, &[old, new(4)]).is_empty());
        let e = feed(&mut c, 35000, &[old, new(5)]);
        assert_eq!(e.contains(&(2, NoReply, 2000)), changed);
    }
}

#[test]
fn thresholds_use_current_request_not_previous_megabytes() {
    let mut c = Classifier::default();
    let rx = |delta| socket(1, 4, 3000, 2 * M + delta);
    feed(&mut c, 0, &[socket(1, 0, 0, 2 * M)]);
    feed(&mut c, 1000, &[rx(0)]);
    assert_eq!(feed(&mut c, 2000, &[rx(0)]), [(1, NoReply, 1000)]);
    assert_eq!(feed(&mut c, 3000, &[rx(202)]), [(1, FirstReply, 2000)]);
    assert!(feed(&mut c, 4000, &[rx(4095)]).is_empty());
    assert_eq!(feed(&mut c, 5000, &[rx(4096)]), [(1, Partial, 4000)]);
    assert!(feed(&mut c, 6000, &[rx(32767)]).is_empty());
    assert_eq!(feed(&mut c, 7000, &[rx(32768)]), [(1, Resumed, 6000)]);
}

#[test]
fn tcp_attempt_and_bulk_must_match_the_waiting_peer() {
    let mut c = Classifier::default();
    let tcp = |id, server, rx| Point {
        server,
        tcp: true,
        ..socket(id, 3, 2000, rx)
    };
    let a = socket(12, 4, 3000, M + 80);
    let b = socket(13, 4, 3000, M);
    feed(&mut c, 0, &[socket(12, 0, 0, M), socket(13, 0, 0, M)]);
    feed(&mut c, 1000, &[a, b]);
    feed(&mut c, 2000, &[a, b]);
    let retry = socket(12, 8, 6000, M + 160);
    feed(&mut c, 3000, &[retry, b, tcp(30, 99, 5000)]);
    let e = feed(&mut c, 4000, &[retry, b, tcp(30, 99, M), tcp(31, 13, 800)]);
    assert!(e.contains(&(12, RetryWait, 3000)));
    assert!(e.contains(&(13, TcpAttempt, 3000)));
    assert!(!e.iter().any(|e| e.1 == ToTcp));
    assert_eq!(feed(&mut c, 5000, &[retry, b, tcp(31, 13, 6000)]), []);
    assert_eq!(
        feed(&mut c, 6000, &[retry, b, tcp(31, 13, M)]),
        [(13, ToTcp, 5000)]
    );
}

#[test]
fn no_association_with_unknown_or_ambiguous_source() {
    for server in [0, 5] {
        let mut c = Classifier::default();
        let p = |id, n: u64| Point {
            server,
            ..socket(id, n * 4, n * 3000, M)
        };
        let tcp = |n| Point {
            tcp: true,
            server,
            ..socket(3, 3, 1800, 800 + n * M)
        };
        feed(&mut c, 0, &[p(1, 0), p(2, 0), tcp(0)]);
        for i in 1..=4 {
            let e = feed(&mut c, i * 1000, &[p(1, 1), p(2, 1), tcp((i >= 3) as u64)]);
            assert!(!e.iter().any(|e| matches!(e.1, ToTcp | TcpAttempt)));
        }
    }
}

#[test]
fn one_long_wait_only_rearms_for_a_real_retry() {
    let mut c = Classifier::default();
    let start = socket(1, 0, 0, M);
    let silent = socket(1, 4, 3000, M + 80);
    feed(&mut c, 0, &[start]);
    feed(&mut c, 1000, &[silent]);
    assert_eq!(feed(&mut c, 2000, &[silent]), [(1, SmallReplies, 1000)]);
    for t in 3..=10 {
        assert!(feed(&mut c, t * 1000, &[silent]).is_empty());
    }
    let retry = socket(1, 8, 6100, M + 160);
    assert!(feed(&mut c, 11000, &[retry]).is_empty());
    assert_eq!(feed(&mut c, 12000, &[retry]), [(1, RetryWait, 11000)]);
    assert!(feed(&mut c, 13000, &[retry]).is_empty());
    assert_eq!(
        feed(&mut c, 14000, &[socket(1, 8, 6100, M + 50000)]),
        [(1, Resumed, 13000)]
    );
    assert!(feed(&mut c, 15000, &[socket(1, 8, 6100, 2 * M)]).is_empty());
}

#[test]
fn compact_warm_request_but_not_ack_train_can_stall() {
    for (packets, reported) in [(4, true), (32, false)] {
        let mut c = Classifier::default();
        feed(&mut c, 0, &[socket(1, 0, 0, 12000)]);
        let p = socket(1, packets, 3000, 12300);
        feed(&mut c, 1000, &[p]);
        let e = feed(&mut c, 2000, &[p]);
        assert_eq!(e.contains(&(1, SmallReplies, 1000)), reported);
    }
}

#[test]
fn retry_can_follow_a_large_unanswered_upload_before_first_bulk() {
    let mut c = Classifier::default();
    feed(&mut c, 0, &[socket(5, 20, 18000, 11000)]);
    let request = socket(5, 40, 32000, 12000);
    feed(&mut c, 1000, &[request, socket(2, 80, 9000, 3 * M)]);
    assert_eq!(feed(&mut c, 2000, &[request]), [(5, Parallel, 1000)]);
    for t in 3..10 {
        assert!(feed(&mut c, t * 1000, &[request]).is_empty());
    }
    let retry = socket(5, 44, 34700, 12200);
    assert!(feed(&mut c, 10000, &[retry]).is_empty());
    assert_eq!(feed(&mut c, 11000, &[retry]), [(5, RetryWait, 10000)]);
}

#[test]
fn sparse_upload_only_traffic_is_not_a_media_wait() {
    let mut c = Classifier::default();
    for t in 0..15 {
        let p = socket(1, 80 + 4 * t, 80000 + 3100 * t, 10000 + 200 * t);
        for (_, signal, _) in feed(&mut c, t * 1000, &[p]) {
            assert!(!matches!(
                signal,
                Waiting | NoReply | SmallReplies | RetryWait | Slow
            ));
        }
    }
}

#[test]
fn consecutive_slow_replies_are_not_masked_by_the_second_upload() {
    let mut c = Classifier::default();
    feed(&mut c, 0, &[socket(1, 0, 0, 9000)]);
    feed(&mut c, 1000, &[socket(1, 12, 10000, 59000)]);
    let e = feed(&mut c, 2000, &[socket(1, 24, 20000, 259000)]);
    assert_eq!(e, [(1, Slow, 1000)]);
}

#[test]
fn fast_refill_after_empty_interval_is_not_a_slow_download() {
    let mut c = Classifier::default();
    feed(&mut c, 0, &[socket(1, 0, 0, M)]);
    let p = socket(1, 12, 11000, M + 150000);
    feed(&mut c, 1000, &[p]);
    feed(&mut c, 2000, &[p]);
    assert_eq!(
        feed(&mut c, 3000, &[socket(1, 13, 11100, 3 * M - 1000)]),
        [(1, FastReply, 2000)]
    );
}

#[test]
fn background_is_not_confirmation_or_recovery_and_order_does_not_matter() {
    for reverse in [false, true] {
        let mut c = Classifier::default();
        let pair = |a, b| if reverse { [b, a] } else { [a, b] };
        let busy = socket(2, 0, 0, 3 * M);
        let quiet = socket(1, 5, 3500, M + 99);
        feed(&mut c, 0, &pair(socket(1, 0, 0, M), socket(2, 0, 0, M)));
        feed(&mut c, 1000, &pair(quiet, busy));
        assert_eq!(
            feed(&mut c, 2000, &pair(quiet, busy)),
            [(1, Parallel, 1000)]
        );
        let retry = socket(1, 10, 7000, M + 188);
        feed(&mut c, 3000, &pair(quiet, busy));
        feed(&mut c, 4000, &pair(retry, busy));
        assert_eq!(
            feed(&mut c, 5000, &pair(retry, busy)),
            [(1, RetryWait, 4000)]
        );
        assert!(feed(&mut c, 6000, &pair(retry, socket(2, 0, 0, 9 * M))).is_empty());
    }
}

#[test]
fn report_transport_change_once_and_only_after_measured_growth() {
    for tcp in [false, true] {
        let mut c = Classifier::default();
        let same = |p: Point| Point { tcp, ..p };
        let opposite = |p: Point| Point {
            tcp: !tcp,
            server: 1,
            ..p
        };
        let other = opposite(socket(2, 4, 0, 9000));
        let starved = same(socket(1, 4, 3000, M));
        let mut base = other;
        base.totals.up = None;
        feed(&mut c, 0, &[same(socket(1, 0, 0, M)), base]);
        feed(&mut c, 1000, &[starved, base]);
        assert_eq!(feed(&mut c, 2000, &[starved, base]), [(1, NoReply, 1000)]);
        let unrelated = opposite(socket(3, 15, 0, 3 * M));
        assert!(feed(&mut c, 3000, &[starved, base, unrelated]).is_empty());
        let growth = opposite(socket(2, 5, 120, 2 * M));
        let kind = if tcp { ToQuic } else { ToTcp };
        assert_eq!(feed(&mut c, 4000, &[growth, starved]), [(1, kind, 3000)]);
        assert!(feed(&mut c, 5000, &[starved, opposite(socket(2, 7, 180, 4 * M))]).is_empty());
        assert_eq!(
            feed(&mut c, 6000, &[same(socket(1, 4, 3000, 2 * M))]),
            [(1, Resumed, 5000)]
        );
    }
}

#[test]
fn shadow_uses_only_primary_counters_and_rejects_restarts() {
    let data=b"GEN 123\nB 10 501\nC 8 4 udp 1 4 200 600\nD 501 8 Slow 1000 2\nL 10 4 udp 1 2 failure\nA 501 8 1\nMID 999 8 90000\nB 11 1501\nC 8 4 udp 1 5 - 605\n";
    let mut frames = vec![];
    input::shadow(&data[..], |f| frames.push(f)).unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].rows.len(), 1);
    assert_eq!(frames[0].rows[0].totals.rx, 600);
    assert_eq!(frames[0].rows[0].port, None);
    let tokens = b"B 10 501\nC 8 4 udp 1 4 200 600 7\n";
    input::shadow(&tokens[..], |f| assert_eq!(f.rows[0].port, Some(7))).unwrap();
    assert_eq!(
        (frames[1].wall, frames[1].ms, frames[1].rows[0].totals.up),
        (11000, 1501, None)
    );
    for bad in [
        "GEN 1\nB 10 0\nGEN 2\n",
        "B 10 0\nC 1 2 udp 1 4 50\n",
        "B 1 2\nB 2 2\n",
        "B 1 2\nC 1 2 tcp 1 2 300 500 invalid\n",
        "B 1 2\nC 1 2 udp 1 2 300 500 0\n",
    ] {
        assert!(input::shadow(bad.as_bytes(), |_| {}).is_err());
    }
}
