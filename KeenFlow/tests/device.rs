use keenflow::{
    device::{Decision, Device, Step},
    Counters, Frame, Point,
};
use Step::*;

fn flow(id: u32, server: u32, port: u32, rx: u64) -> Point {
    Point {
        id,
        client: 1,
        server,
        variant: Some(1),
        port: Some(port),
        totals: Counters {
            tx: 20,
            up: Some(20000),
            rx,
        },
        ..Point::default()
    }
}
fn request(mut p: Point, reply: u64) -> Point {
    p.totals.tx += 12;
    p.totals.up = Some(p.totals.up.unwrap() + 10649);
    p.totals.rx += reply;
    p
}
fn frame(d: &mut Device, t: u64, rows: &[Point]) -> Vec<Decision> {
    let mut ev = vec![];
    d.sample(
        &Frame {
            ms: t,
            wall: t,
            rows: rows.to_vec(),
            ..Frame::default()
        },
        |_| {},
        |e| ev.push(e),
    );
    ev
}
fn steps(d: &mut Device, t: u64, rows: &[Point]) -> Vec<Step> {
    frame(d, t, rows).into_iter().map(|e| e.step).collect()
}
fn held() -> (Device, Point) {
    let mut d = Device::default();
    let first = flow(1, 5, 11, 1_000_000);
    let p = request(first, 461);
    frame(&mut d, 0, &[first]);
    frame(&mut d, 1000, &[p]);
    assert_eq!(steps(&mut d, 2000, &[p]), [Delayed, HelpCurrent]);
    (d, p)
}

#[test]
fn watch_a_refill_beyond_partial_progress_and_record_the_actual_burst() {
    for reverse in [false, true] {
        let pair = |a, b| if reverse { [b, a] } else { [a, b] };
        let mut d = Device::default();
        let mut a = flow(1, 5, 11, 1_000_000);
        let mut b = flow(2, 8, 12, 1_000_000);
        frame(&mut d, 0, &pair(a, b));
        frame(&mut d, 1000, &pair(a, b));
        a = request(a, 12300);
        frame(&mut d, 2000, &pair(a, b));
        a.totals.rx += 350000;
        let r = frame(&mut d, 3000, &pair(a, b));
        assert!(r.iter().any(|e| e.step == StartupRisk && e.flow.id == 1));
        a.totals.rx += 520000;
        assert!(!steps(&mut d, 4000, &pair(a, b)).contains(&StartupRisk));
        b.totals.rx += 2200000;
        let r = frame(&mut d, 5000, &pair(a, b));
        let bulk = r.iter().find(|e| e.step == StartupBurst).unwrap();
        assert_eq!(
            (bulk.flow.id, bulk.other, bulk.bytes),
            (1, Some(2), 2200000)
        );
        assert!(!steps(&mut d, 6000, &pair(a, b)).contains(&StartupBurst));
    }
}

#[test]
fn repeated_start_survives_the_previous_clips_tail_and_a_missing_sibling() {
    let mut d = Device::default();
    let mut a = flow(1, 5, 11, 1000000);
    let mut b = flow(2, 8, 12, 1000000);
    let c = flow(3, 9, 13, 1000000);
    frame(&mut d, 0, &[a, b, c]);
    frame(&mut d, 1000, &[a, b, c]);
    a = request(a, 12000);
    frame(&mut d, 2000, &[a, b, c]);
    a.totals.rx += 330000;
    frame(&mut d, 3000, &[a, b, c]);
    b.totals.rx += 2000000;
    frame(&mut d, 4000, &[a, b, c]);
    frame(&mut d, 5000, &[a, b, c]);
    a = request(a, 12477);
    b.totals.rx += 1097376;
    assert!(!steps(&mut d, 6000, &[a, b]).contains(&StartupRisk));
    a.totals.rx += 348732;
    assert!(!steps(&mut d, 7000, &[c, b, a]).contains(&StartupRisk));
    a.totals.rx += 536401;
    let r = frame(&mut d, 8000, &[a, b, c]);
    assert_eq!(
        r.iter()
            .filter(|d| d.step == StartupRisk && d.flow.id == 1)
            .count(),
        1
    );
    a.totals.rx += 542008;
    assert!(!steps(&mut d, 9000, &[a, b, c]).contains(&StartupRisk));
    b.totals.rx += 2158949;
    assert!(steps(&mut d, 10000, &[a, b, c]).contains(&StartupBurst));
}

#[test]
fn a_small_single_request_after_bulk_does_not_get_an_extra_lease() {
    let mut d = Device::default();
    let mut a = flow(1, 5, 11, 1000000);
    let mut b = flow(2, 8, 12, 1000000);
    frame(&mut d, 0, &[a, b]);
    b.totals.rx += 2306755;
    frame(&mut d, 1000, &[a, b]);
    frame(&mut d, 2000, &[a, b]);
    a.totals.tx += 6;
    a.totals.up = Some(22841);
    a.totals.rx += 7789;
    frame(&mut d, 3000, &[a, b]);
    let first = steps(&mut d, 4000, &[a, b]);
    assert_eq!(first, [PossiblePrefetch]);
    a = request(a, 0);
    assert!(!steps(&mut d, 5000, &[a, b]).contains(&Delayed));
    assert!(steps(&mut d, 6000, &[a, b]).contains(&Delayed));
}

#[test]
fn ack_prefetch_gap_and_reset_never_become_startup_votes() {
    for case in 0..5 {
        let mut d = Device::default();
        let mut a = flow(1, 5, 11, 1000000);
        frame(&mut d, 0, &[a]);
        if case == 0 {
            a.totals.rx += 750000;
        }
        frame(&mut d, 1000, &[a]);
        a = request(a, 12000);
        if case == 1 {
            a.totals.tx += 300;
        }
        frame(&mut d, 2000, &[a]);
        if case == 2 {
            a.port = Some(99);
        }
        a.totals.rx += if case == 3 { 2100000 } else { 320000 };
        let now = if case == 4 { 3700 } else { 3000 };
        assert!(!steps(&mut d, now, &[a]).contains(&StartupRisk));
    }
}

#[test]
fn recent_overlapping_video_only_qualifies_a_partial_response() {
    for (first, second, expected) in [
        (450000, 550000, OtherBusy),
        (0, 0, Delayed),
        (210, 0, Delayed),
    ] {
        let mut d = Device::default();
        let mut a = flow(1, 5, 11, 1000000);
        let mut b = flow(2, 8, 12, 1000000);
        frame(&mut d, 0, &[a, b]);
        a = request(a, first);
        b.totals.rx += 700000;
        frame(&mut d, 1000, &[b, a]);
        a.totals.rx += second;
        let events = frame(&mut d, 2005, &[a, b]);
        assert_eq!(events[0].step, expected);
        if expected == OtherBusy {
            assert_eq!(events[0].other, Some(2));
            assert!(!events.iter().any(|e| e.step == HelpCurrent));
        } else {
            assert!(events.iter().any(|e| e.step == HelpCurrent));
        }
    }
}

#[test]
fn quiet_sibling_is_not_current_delivery() {
    for (still_receiving, expected) in [(0, SlowTransfer), (80_000, OtherBusy)] {
        let mut d = Device::default();
        let mut a = flow(1, 5, 11, 1_000_000);
        let mut b = flow(2, 8, 12, 1_000_000);
        frame(&mut d, 0, &[a, b]);
        a = request(a, 75000);
        b.totals.rx += 200000;
        frame(&mut d, 1000, &[a, b]);
        a.totals.rx += 228000;
        b.totals.rx += still_receiving;
        let decisions = frame(&mut d, 1997, &[b, a]);
        assert_eq!(decisions.len(), 1);
        assert_eq!((decisions[0].step, decisions[0].other), (expected, Some(2)));
    }
}

#[test]
fn a_recovery_on_the_other_port_is_not_a_second_stall() {
    let (mut d, mut b) = held();
    let mut a = flow(2, 8, 12, 1_000_000);
    frame(&mut d, 2500, &[a, b]);
    a = request(a, 75000);
    b.totals.rx += 900000;
    assert!(steps(&mut d, 3500, &[a, b]).contains(&SameFlow));
    a.totals.rx += 228000;
    assert_eq!(steps(&mut d, 4500, &[a, b]), [OtherBusy]);
}

#[test]
fn a_finished_parallel_burst_does_not_mask_a_sustained_slow_response() {
    for reverse in [false, true] {
        let pair = |a, b| if reverse { [b, a] } else { [a, b] };
        let mut d = Device::default();
        let mut a = flow(1, 5, 11, 1_000_000);
        let mut b = flow(2, 8, 12, 1_000_000);
        frame(&mut d, 0, &pair(a, b));
        a = request(a, 900);
        frame(&mut d, 1000, &pair(a, b));
        a.totals.rx += 117_000;
        b.totals.rx += 800_000;
        frame(&mut d, 2000, &pair(a, b));
        a.totals.rx += 191_000;
        let decisions = frame(&mut d, 3000, &pair(a, b));
        assert_eq!(decisions.len(), 1);
        assert_eq!(
            (decisions[0].step, decisions[0].other),
            (SlowTransfer, Some(2))
        );
        assert_eq!(d.next_variant(3050, flow(3, 5, 13, 0), &[1, 2]), None);
    }
}

#[test]
fn playback_risk_needs_live_media_then_device_silence_not_a_retry() {
    for (skip, retry) in [(false,false),(true,false),(false,true),(true,true)] {
        let mut d = Device::default();
        d.retry_demand=retry;
        let a = flow(1, 5, 11, 1_000_000);
        let mut b = flow(2, 7, 12, 1_000_000);
        b.tcp = true;
        frame(&mut d, 0, &[a, b]);
        let a = request(a, 180);
        b.totals.rx += 620_000;
        frame(&mut d, 1000, &[a, b]);
        assert!(steps(&mut d, 2000, &[a, b]).contains(&Delayed));
        for t in [3000, 4000, 5000] {
            let rows = [a, b];
            let visible = if skip && t == 4000 {
                &rows[1..]
            } else {
                &rows[..]
            };
            assert!(!steps(&mut d, t, visible).contains(&PlaybackRisk));
        }
        let ev = frame(&mut d, 6000, &[a, b]);
        assert_eq!(ev.len(), 1);
        assert_eq!(
            (ev[0].step, ev[0].flow.id, ev[0].bytes),
            (PlaybackRisk, 1, 180)
        );
        assert!(steps(&mut d, 7000, &[a, b]).is_empty());
        let a = request(a, 350);
        frame(&mut d, 8000, &[a, b]);
        let next=steps(&mut d, 9000, &[a, b]);
        if retry {
            assert_eq!(next,[RetryDemand]);
        } else {
            assert!(next.is_empty());
        }
        assert!(steps(&mut d,10000,&[a,b]).is_empty());
    }
}

#[test]
fn no_playback_risk_on_idle_progress_reset_or_unknown_counters() {
    for case in 0..8 {
        let mut d = Device::default();
        let mut a = flow(1, 5, 11, 1_000_000);
        let mut b = flow(2, 7, 12, 1_000_000);
        frame(&mut d, 0, &[a, b]);
        if case != 0 {
            a = request(a, 180);
        }
        if case != 1 {
            b.totals.rx += 620_000;
        }
        frame(&mut d, 1000, &[a, b]);
        frame(&mut d, 2000, &[a, b]);
        for i in 3..=10 {
            if case == 2 && i == 4 {
                b.totals.rx += 460_000;
            }
            if case == 3 && i == 4 {
                a.port = Some(42);
            }
            if case == 4 && i == 4 {
                a.totals.rx = 1;
            }
            if case == 5 && (3..=6).contains(&i) {
                continue;
            }
            if case == 6 && i == 5 {
                a.totals.rx += 420_000;
            }
            if case == 7 {
                b.totals.rx += 10_000;
            }
            let rows = [a, b];
            let visible = if case == 6 && i == 4 {
                &rows[1..]
            } else {
                &rows[..]
            };
            assert!(
                !steps(&mut d, i * 1000, visible).contains(&PlaybackRisk),
                "case {case}"
            );
        }
    }
}

#[test]
fn early_warning_does_not_send_help_for_a_fast_refill() {
    let mut d = Device::default();
    let base = flow(1, 1, 1, 500000);
    let p = request(base, 204);
    frame(&mut d, 0, &[base]);
    frame(&mut d, 1000, &[p]);
    assert_eq!(steps(&mut d, 1200, &[p]), [Delayed]);
    let mut end = p;
    end.totals.rx += 550000;
    assert_eq!(steps(&mut d, 1300, &[end]), [SameFlow]);
    assert_eq!(d.next_variant(1400, flow(2, 1, 2, 9000), &[1, 2]), None);
}

#[test]
fn do_not_pick_a_winner_among_equal_stalls() {
    let mut d = Device::default();
    let a = flow(1, 5, 11, 1000000);
    let b = flow(2, 8, 12, 1000000);
    frame(&mut d, 0, &[a, b]);
    let pa = request(a, 200);
    let pb = request(b, 0);
    frame(&mut d, 1000, &[pa, pb]);
    assert_eq!(steps(&mut d, 2000, &[pb, pa]), [Multiple]);
    assert_eq!(d.next_variant(2100, flow(3, 5, 13, 0), &[1, 2]), None);
}

#[test]
fn fresh_retry_is_cancelled_by_other_data_gaps_or_resets() {
    for mode in 0..4 {
        let (mut d, old) = held();
        let q = flow(2, 5, 12, 10000);
        let mut b = flow(3, 7, 13, 500000);
        frame(&mut d, 3000, &[old, q, b]);
        let mut fail = request(q, 100);
        frame(&mut d, 4000, &[old, fail, b]);
        let mut t = 5000;
        match mode {
            0 => b.totals.rx += 300000,
            1 => t = 8500,
            2 => fail.totals.rx = 10,
            _ => fail.variant = Some(3),
        }
        for ms in [t, t + 1000, t + 2000] {
            assert!(!steps(&mut d, ms, &[old, fail, b]).contains(&TryAnother));
            assert_ne!(d.next_variant(ms, flow(4, 5, 14, 1000), &[1, 2]), Some(2));
        }
    }
}

#[test]
fn clients_never_share_evidence() {
    let (mut d, p) = held();
    let mut q = flow(2, 5, 12, 10000);
    q.client = 2;
    assert!(steps(&mut d, 3000, &[p, q]).is_empty());
    assert!(d.mixed);
    assert_eq!(d.next_variant(3000, q, &[1, 2]), None);
}

#[test]
fn keep_on_reconnect_and_change_only_after_an_independent_failure() {
    for (response, expected) in [(240000, NewFlow), (461, TryAnother)] {
        let (mut d, first) = held();
        let second = flow(2, 5, 12, 10000);
        assert_eq!(d.next_variant(2500, second, &[2, 1]), Some(1));
        assert_eq!(d.next_variant(2500, first, &[2, 1]), None);
        assert_eq!(d.next_variant(2500, second, &[2]), None);
        assert!(steps(&mut d, 3000, &[first, second]).contains(&KeepVariant));
        let next = request(second, response);
        let a = steps(&mut d, 4000, &[first, next]);
        let b = steps(&mut d, 5000, &[first, next]);
        let third = flow(3, 5, 13, 0);
        assert_eq!(
            d.next_variant(5000, third, &[1, 2]),
            (response < 4096).then_some(2)
        );
        assert_eq!(d.next_variant(5000, third, &[1]), None);
        assert!(a.iter().chain(&b).any(|s| *s == expected), "{a:?} {b:?}");
        assert!(!a
            .iter()
            .chain(&b)
            .any(|s| *s == if response < 4096 { NewFlow } else { TryAnother }));
        for i in 6..10 {
            assert!(!steps(&mut d, i * 1000, &[first, next]).contains(&TryAnother));
        }
    }
}

#[test]
fn renewed_data_on_either_port_revokes_a_pending_change() {
    for original_recovers in [true, false] {
        let (mut d, mut first) = held();
        let second = flow(2, 5, 12, 10000);
        frame(&mut d, 3000, &[first, second]);
        let mut retry = request(second, 100);
        frame(&mut d, 4000, &[first, retry]);
        assert!(steps(&mut d, 5000, &[first, retry]).contains(&TryAnother));
        let future = flow(3, 5, 13, 0);
        // A new connection can arrive between two counter snapshots.
        assert_eq!(d.next_variant(5100, future, &[1, 2]), Some(2));
        let expected = if original_recovers {
            first.totals.rx += 33129;
            SameFlow
        } else {
            retry.totals.rx += 33129;
            NewFlow
        };
        assert!(steps(&mut d, 6000, &[first, retry]).contains(&expected));
        for t in (7000..=14000).step_by(1000) {
            assert_eq!(d.next_variant(t - 100, future, &[1, 2]), None);
            assert!(!steps(&mut d, t, &[first, retry]).contains(&TryAnother));
        }
    }
}

#[test]
fn no_change_after_many_requests_on_one_port() {
    let (mut d, mut p) = held();
    for i in 3..25 {
        if i % 3 == 0 {
            p = request(p, 50);
        }
        assert!(steps(&mut d, i * 1000, &[p])
            .iter()
            .all(|s| !matches!(s, TryAnother | KeepVariant | HelpCurrent)));
    }
    p.totals.rx += 600000;
    assert!(steps(&mut d, 25000, &[p]).contains(&SameFlow));
}

#[test]
fn background_bulk_is_not_recovery_or_a_reason_to_rotate() {
    for reversed in [false, true] {
        let pair = |a, b| if reversed { [b, a] } else { [a, b] };
        let mut d = Device::default();
        let a = flow(1, 5, 11, 1000000);
        let mut b = flow(2, 7, 12, 1000000);
        b.tcp = true;
        frame(&mut d, 0, &pair(a, b));
        let a = request(a, 400);
        frame(&mut d, 1000, &pair(a, b));
        b.totals.rx += 200000;
        let e = frame(&mut d, 2000, &pair(a, b));
        assert_eq!(e.len(), 1);
        assert_eq!(
            (e[0].step, e[0].flow.id, e[0].other),
            (OtherBusy, 1, Some(2))
        );
        b.totals.rx += 500000;
        assert!(steps(&mut d, 3000, &pair(a, b)).is_empty());
    }
}

#[test]
fn repeated_id_missing_evidence_and_switched_variants_are_not_a_second_trial() {
    for case in 0..6 {
        let (mut d, old) = held();
        let mut q = flow(2, 5, 12, 10000);
        match case {
            0 => q.port = Some(11),
            1 => q.server = 6,
            2 => q.tcp = true,
            3 => q.variant = Some(2),
            4 => q.port = None,
            _ => q.variant = None,
        }
        for i in 3..=7 {
            if i == 4 {
                q = request(q, 100)
            }
            let e = steps(&mut d, i * 1000, &[old, q]);
            assert!(!e.iter().any(|s| matches!(s, KeepVariant | TryAnother)));
        }
    }
}
