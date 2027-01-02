use keenflow::{
    delivery::{Delivery, RuleMeter},
    Counters, Frame, Point,
};

#[test]
fn shared_marks_are_neither_per_flow_nor_per_lease() {
    let mut meter = RuleMeter::default();
    let mut out = vec![];
    for (tick, n, bytes) in [
        (1000, 84, 77727),
        (2000, 84, 77727),
        (3000, 84, 77727),
        (4000, 85, 78998),
        (5000, 85, 78998),
        (6000, 85, 78998),
    ] {
        for _ in 0..3 {
            meter
                .record(tick, &format!("Y {tick} udp {n} {bytes}"), &mut out)
                .unwrap();
        }
    }
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text.matches("RULE_DELTA").count(), 1);
    assert!(text.contains("RULE_DELTA 3000 4000 udp 1 1271\n"));
}

#[test]
fn rule_resets_stale_ticks_and_transports_do_not_cross() {
    let mut meter = RuleMeter::default();
    let mut out = vec![];
    for (at, row) in [
        (1000, "Y 1000 tcp 7 700"),
        (1000, "Y 1000 udp 84 77727"),
        (2000, "Y 2000 udp 0 0"),
        (2000, "Y 2100 tcp 10 1000"),
        (2000, "Y 2000 tcp 8 800"),
        (3000, "Y 1500 tcp 9 900"),
        (3000, "Y 3000 tcp 9 900 garbage"),
        (13000, "Y 13000 udp 190 19000"),
    ] {
        meter.record(at, row, &mut out).unwrap();
    }
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text.matches("RULE_GAP").count(), 2);
    assert_eq!(text.matches("RULE_DELTA").count(), 1);
    assert!(text.contains("RULE_DELTA 1000 2000 tcp 1 100\n"));
}
fn p(id: u32, rx: u64) -> Point {
    Point {
        id,
        client: 1,
        tcp: false,
        server: id,
        port: Some(id),
        totals: Counters {
            tx: 4,
            up: Some(7000),
            rx,
        },
        ..Point::default()
    }
}
#[derive(Default)]
struct Trial {
    tracker: Delivery,
    output: Vec<u8>,
}
impl Trial {
    fn step(&mut self, ms: u64, rows: Vec<Point>, events: &[(&str, u32, u64)]) {
        self.tracker
            .sample(
                &Frame {
                    ms,
                    rows,
                    ..Default::default()
                },
                events,
                &mut self.output,
            )
            .unwrap();
    }
    fn log(self) -> String {
        String::from_utf8(self.output).unwrap()
    }
}
const START: &[(&str, u32, u64)] = &[("A", 1, 1)];
#[test]
fn renewed_but_quiet_then_device_recovers_on_a_different_socket() {
    let mut run = Trial::default();
    for i in 1..=19 {
        let response = if i >= 5 { 228 } else { 0 };
        let peer = if i >= 19 {
            5_050_779
        } else if i > 5 {
            70_000
        } else {
            0
        };
        let events = match i {
            1 => START,
            4 => &[("K", 1, 0), ("A", 1, 1)],
            7 => &[("K", 1, 0)],
            _ => &[],
        };
        run.step(
            i * 1000,
            vec![p(1, 90000 + response), p(2, 500000 + peer)],
            events,
        );
    }
    assert_eq!(run.log(),"EFFECT 1000 1 4000 quiet 0 0\nEFFECT 4000 1 7000 quiet 228 0\nRECOVERY 1000 1 19000 other 2 4980779\n");
}
#[test]
fn no_delivery_credit_for_reset_gap_unidentified_or_different_viewer() {
    for mode in 0..6 {
        let mut run = Trial::default();
        run.step(1000, vec![p(1, 10000)], START);
        let mut next = p(1, 700000);
        match mode {
            0 => next.client = 7,
            1 => next.port = Some(7),
            2 => next.totals.tx = 0,
            3 => next.port = None,
            4 => next.server = 3,
            _ => {}
        }
        run.step(
            if mode == 5 { 3000 } else { 2000 },
            vec![next],
            &[("K", 1, 2)],
        );
        assert!(run.log().contains("unknown"));
    }
}
#[test]
fn first_counter_is_not_a_recovery_and_rule_hits_are_not_playback() {
    let mut run = Trial::default();
    run.step(1000, vec![p(1, 5)], START);
    run.step(2000, vec![p(1, 5)], &[("K", 1, 2)]);
    run.step(3000, vec![p(1, 5), p(2, 9_000_000)], &[]);
    run.step(4000, vec![p(1, 200005), p(2, 9_000_000)], &[]);
    assert_eq!(
        run.log(),
        "EFFECT 1000 1 2000 quiet 0 2\nRECOVERY 1000 1 4000 same 1 200000\n"
    );
}
#[test]
fn late_and_parallel_do_not_count_as_in_window_delivery() {
    let mut run = Trial::default();
    run.step(1000, vec![p(1, 0), p(2, 1234)], START);
    run.step(
        2000,
        vec![p(1, 9000), p(2, 800000)],
        &[("K", 1, 5), ("A", 1, 1)],
    );
    run.step(3000, vec![p(1, 400000), p(2, 800000)], &[("K", 1, 0)]);
    let log = run.log();
    assert!(log.contains("partial 9000 5\nPARALLEL 1000 1 2000 2 798766"));
    assert!(log.contains("late 391000 0"));
    assert!(!log.contains("media"));
}
