use keenflow::{
    adaptive::{Classifier, Signal},
    Counters, Frame, Point,
};

#[test]
fn receive_only_bulk_is_reported_once_and_never_predicted() {
    let mut c = Classifier::default();
    tick(&mut c, 0, 0, 0);
    let events: Vec<_> = (1..=15)
        .flat_map(|i| tick(&mut c, 100 * i, 0, i * 240000))
        .collect();
    assert_eq!(events, [(1, Signal::Prefetch)]);
}

#[test]
fn coarse_background_needs_two_chunks_and_must_not_include_a_late_answer() {
    let mut c = Classifier::default();
    tick(&mut c, 0, 0, M);
    assert!(tick(&mut c, 1000, 0, M + 400000).is_empty());
    assert_eq!(tick(&mut c, 2000, 0, M + 800000), [(1, Signal::Prefetch)]);
    assert!(tick(&mut c, 3000, 0, M + 1200000).is_empty());

    let mut late = Classifier::default();
    tick(&mut late, 0, 0, M);
    tick(&mut late, 1000, 1, M);
    assert_eq!(tick(&mut late, 2000, 1, M), [(1, Signal::NoReply)]);
    assert_eq!(tick(&mut late, 3000, 1, M + 400000), [(1, Signal::Resumed)]);
    assert!(tick(&mut late, 4000, 1, M + 800000).is_empty());
}

#[test]
fn a_continuing_prefetch_and_a_collapse_with_same_upload_are_distinct() {
    for (volume, signal) in [(50000, Signal::Prefetch), (12000, Signal::Slow)] {
        let mut c = Classifier::default();
        for i in 0..=15 {
            assert!(tick(&mut c, 100 * i, 0, i * 50000).is_empty());
        }
        let events: Vec<_> = (1..=5)
            .flat_map(|i| tick(&mut c, 1500 + 100 * i, 1, 750000 + i * volume))
            .collect();
        assert_eq!(events, [(1, signal)]);
    }
}

const M: u64 = 1024 * 1024;

#[test]
fn two_rx_intervals_do_not_count_as_one_fast_refill() {
    for (first, second, dt) in [(556574, 520265, 1005), (448799, 856470, 1001)] {
        let mut c = Classifier::default();
        tick(&mut c, 0, 0, M);
        assert!(tick(&mut c, 1000, 1, M + first).is_empty());
        assert_eq!(
            tick(&mut c, 1000 + dt, 1, M + first + second),
            [(1, Signal::Slow)]
        );
    }
}

#[test]
fn silent_period_before_request_does_not_discount_the_answer() {
    let mut c = Classifier::default();
    tick(&mut c, 0, 0, M);
    tick(&mut c, 2000, 1, M);
    assert_eq!(tick(&mut c, 2100, 1, M + 800000), [(1, Signal::FastReply)]);
}

#[test]
fn coarse_sustained_download_is_not_the_same_as_a_drop_after_request() {
    for (part, expected) in [(500000, Signal::Prefetch), (120000, Signal::Slow)] {
        let mut c = Classifier::default();
        for i in 0..=2 {
            tick(&mut c, i * 1000, 0, M + i * 500000);
        }
        let base = M + 1000000;
        tick(&mut c, 3000, 1, base + part);
        assert_eq!(tick(&mut c, 4000, 1, base + 2 * part), [(1, expected)]);
    }
}

#[test]
fn missing_sample_is_not_evidence_of_a_slow_download_or_prefetch() {
    let mut c = Classifier::default();
    tick(&mut c, 0, 0, M);
    step(&mut c, 600, vec![]);
    let mut events = tick(&mut c, 1200, 1, M + 550000);
    events.extend(tick(&mut c, 2200, 1, M + 1070000));
    assert!(!events
        .iter()
        .any(|e| matches!(e.1, Signal::Slow | Signal::Prefetch)));
}

#[test]
fn newly_seen_flow_with_upload_only_uses_earlier_evidence() {
    let mut c = Classifier::default();
    tick(&mut c, 0, 0, M);
    tick(&mut c, 300, 1, M);
    tick(&mut c, 400, 1, M + 50000);
    let already = flow(5, 12, 13000, 20000);
    let events = step(&mut c, 600, vec![flow(1, 10, 11000, M + 150000), already]);
    assert_eq!(events, [(1, Signal::Slow)]);
    assert_eq!(
        step(&mut c, 700, vec![flow(6, 12, 13000, 20000)]),
        [(6, Signal::Forecast)]
    );
    assert!(step(&mut c, 4000, vec![flow(7, 12, 13000, 20000)])
        .iter()
        .all(|v| v.1 == Signal::Unknown));
}
fn flow(id: u32, tx: u64, up: u64, rx: u64) -> Point {
    Point {
        id,
        server: 11,
        totals: Counters {
            tx,
            up: Some(up),
            rx,
        },
        ..Point::default()
    }
}
fn step(c: &mut Classifier, ms: u64, rows: Vec<Point>) -> Vec<(u32, Signal)> {
    let mut result = Vec::new();
    c.sample(
        &Frame {
            ms,
            wall: ms,
            rows,
            ..Frame::default()
        },
        |e| result.push((e.id, e.signal)),
    );
    result
}
fn tick(c: &mut Classifier, t: u64, seq: u64, rx: u64) -> Vec<(u32, Signal)> {
    step(c, t, vec![flow(1, seq * 10, seq * 11000, rx)])
}

#[test]
fn no_cause_to_predict_until_delivery_is_measured() {
    let mut c = Classifier::default();
    assert!(tick(&mut c, 0, 0, M).is_empty());
    assert!(tick(&mut c, 500, 1, M).is_empty());
    assert!(tick(&mut c, 699, 1, M + 10).is_empty());
    assert_eq!(tick(&mut c, 700, 1, M + 10), [(1, Signal::SmallReplies)]);
    assert!(tick(&mut c, 900, 1, M + 160000).is_empty());
    assert_eq!(tick(&mut c, 2100, 2, M + 160000), [(1, Signal::Forecast)]);
    assert_eq!(tick(&mut c, 2300, 2, 2 * M), [(1, Signal::Clear)]);
    assert!(tick(&mut c, 3500, 3, 2 * M).is_empty());
    assert_eq!(tick(&mut c, 3600, 3, 3 * M), [(1, Signal::FastReply)]);
}

#[test]
fn steady_small_increments_not_treated_as_silence() {
    let mut c = Classifier::default();
    tick(&mut c, 100, 0, M);
    tick(&mut c, 500, 1, M);
    assert!(tick(&mut c, 600, 1, M + 45000).is_empty());
    assert!(tick(&mut c, 700, 1, M + 90000).is_empty());
    assert_eq!(tick(&mut c, 800, 1, M + 135000), [(1, Signal::Slow)]);
    assert!(tick(&mut c, 1000, 1, M + 200000).is_empty());
}
#[test]
fn another_prefetch_must_not_hide_a_silent_request() {
    let mut c = Classifier::default();
    step(&mut c, 0, vec![flow(1, 0, 0, M), flow(2, 0, 0, M)]);
    assert_eq!(
        step(
            &mut c,
            500,
            vec![flow(1, 10, 11000, 2 * M), flow(2, 0, 0, M)]
        ),
        [(1, Signal::FastReply)]
    );
    assert!(step(&mut c, 750, vec![flow(2, 10, 11000, M)]).is_empty());
    assert_eq!(
        step(&mut c, 950, vec![flow(2, 10, 11000, M)]),
        [(2, Signal::NoReply)]
    );
}
#[test]
fn no_warning_from_acks_missing_counters_or_an_unobserved_gap() {
    let mut c = Classifier::default();
    tick(&mut c, 0, 0, M);
    assert!(step(&mut c, 500, vec![flow(1, 240, 15000, 2 * M)]).is_empty());
    assert!(step(&mut c, 1000, vec![flow(1, 250, 26000, 2 * M)]).is_empty());
    assert!(step(&mut c, 4000, vec![flow(1, 250, 26000, 2 * M)]).is_empty());
    let mut absent = flow(1, 270, 50000, 2 * M);
    absent.totals.up = None;
    assert!(step(&mut c, 4100, vec![absent]).is_empty());
    assert!(step(&mut c, 4400, vec![absent]).is_empty());
    assert!(tick(&mut c, 4900, 0, 0).is_empty());
}
#[test]
fn memory_is_per_peer_protocol_size_and_expires() {
    for case in 0..5 {
        let mut c = Classifier::default();
        tick(&mut c, 0, 0, M);
        tick(&mut c, 300, 1, M);
        tick(&mut c, 400, 1, M + 50000);
        assert_eq!(tick(&mut c, 600, 1, M + 150000), [(1, Signal::Slow)]);
        let t = if case == 4 { 125000 } else { 2000 };
        let p = Point {
            server: if case == 1 { 12 } else { 11 },
            tcp: case == 2,
            ..flow(4, 0, 0, M)
        };
        step(&mut c, t, vec![p]);
        let totals = if case == 3 {
            flow(4, 3, 3000, M)
        } else {
            flow(4, 10, 11000, M)
        }
        .totals;
        let result = step(&mut c, t + 400, vec![Point { totals, ..p }]);
        if case == 0 {
            assert_eq!(result, [(4, Signal::Forecast)]);
        } else {
            assert!(result.is_empty());
        }
    }
}
#[test]
fn fast_replies_to_separate_uploads_have_no_slow_alerts() {
    let mut c = Classifier::default();
    tick(&mut c, 0, 0, M);
    for burst in 1..=4 {
        let t = burst * 2000;
        assert!(tick(&mut c, t, burst, burst * M).is_empty());
        assert!(tick(&mut c, t + 100, burst, burst * M + 200000).is_empty());
        assert_eq!(
            tick(&mut c, t + 200, burst, burst * M + 640000),
            [(1, Signal::FastReply)]
        );
        assert!(tick(&mut c, t + 400, burst, (burst + 1) * M).is_empty());
    }
}
