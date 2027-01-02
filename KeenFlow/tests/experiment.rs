use keenflow::{
    device::{Decision, Step},
    experiment::{Experiment, VoteKind},
    Counters, Frame, Point,
};

fn warning() -> Decision {
    Decision {
        step: Step::Delayed,
        flow: Point {
            id: 7,
            client: 1,
            server: 3,
            port: Some(9),
            totals: Counters {
                tx: 32,
                up: Some(22000),
                rx: 900000,
            },
            ..Point::default()
        },
        elapsed: 1000,
        bytes: 0,
        suspects: 1,
        other: None,
    }
}
fn at(ms: u64, rows: &[Point]) -> Frame {
    Frame {
        ms,
        rows: rows.to_vec(),
        ..Frame::default()
    }
}

#[test]
fn retry_needs_opt_in_and_is_never_an_ordinary_vote() {
    let mut d=warning();
    d.flow.variant=Some(1);
    d.step=Step::PlaybackRisk;
    d.elapsed=5000;
    let check=|d:Decision, on:bool| {
        let mut policy=if on {Experiment::with_retry()} else {Experiment::default()};
        assert_eq!(policy.reset(),on);
        policy.decide(&at(1000,&[d.flow]), &[]);
        policy.decide(&at(2000,&[d.flow]), &[d]).map(|v|v.kind)
    };
    for step in [Step::PlaybackRisk, Step::RetryDemand] {
        d.step=step;
        assert_eq!(check(d,false),None);
        assert_eq!(check(d,true),Some(VoteKind::Retry));
        assert_eq!(check(Decision{bytes:4096,..d},true),None);
        assert_eq!(check(Decision{suspects:2,..d},true),None);
        assert_eq!(check(Decision{elapsed:1400,..d},true),None);
        assert_eq!(check(Decision{flow:Point{tcp:true,..d.flow},..d},true),None);
        assert_eq!(check(Decision{flow:Point{variant:None,..d.flow},..d},true),None);
    }
}

#[test]
fn positive_votes_need_a_current_unique_identified_flow() {
    let d = warning();
    let mut policy = Experiment::default();
    assert!(policy.decide(&at(1000, &[d.flow]), &[d]).is_none());
    let next = at(2000, &[d.flow]);
    let v = policy.decide(&next, &[d]).unwrap();
    assert_eq!(
        v.wire("1-1", [192, 168, 10, 2].into()),
        "KF1 1-1 2000 192.168.10.2 7 udp 32 22000 900000 wait\n"
    );
    assert!(policy.decide(&next, &[d]).is_none());
    assert!(policy.decide(&at(1600, &[d.flow]), &[d]).is_none());
    assert!(policy.decide(&at(4000, &[d.flow]), &[d]).is_none());
    assert!(policy.decide(&at(5000, &[d.flow]), &[]).is_none());
    let slow = Decision {
        step: Step::SlowTransfer,
        ..d
    };
    assert_eq!(
        policy.decide(&at(6000, &[d.flow]), &[slow]).unwrap().kind,
        VoteKind::Slow
    );
    let start = Decision {
        step: Step::StartupRisk,
        ..d
    };
    let next = policy.decide(&at(7000, &[d.flow]), &[start]).unwrap();
    assert!(next
        .wire("1-1", [192, 168, 10, 2].into())
        .ends_with(" startup\n"));
}

#[test]
fn no_action_on_ambiguous_stale_or_diagnostic_only_data() {
    let d = warning();
    let no = |p: Point, ds: &[Decision], rows: &[Point]| {
        let mut policy = Experiment::default();
        policy.decide(&at(1000, &[p]), &[]);
        assert!(policy.decide(&at(2000, rows), ds).is_none());
    };
    for step in [
        Step::OtherBusy,
        Step::HelpCurrent,
        Step::Multiple,
        Step::PlaybackRisk,
        Step::KeepVariant,
        Step::TryAnother,
        Step::SameFlow,
        Step::NewFlow,
        Step::FirstMedia,
        Step::StartupBurst,
        Step::PossiblePrefetch,
        Step::Inconclusive,
    ] {
        no(d.flow, &[Decision { step, ..d }], &[d.flow]);
    }
    no(d.flow, &[d, d], &[d.flow]);
    no(d.flow, &[d], &[d.flow, d.flow]);
    no(d.flow, &[Decision { suspects: 2, ..d }], &[d.flow]);
    no(
        d.flow,
        &[d],
        &[
            d.flow,
            Point {
                client: 2,
                id: 2,
                ..d.flow
            },
        ],
    );
    no(d.flow, &[d], &[]);
    for flow in [
        Point {
            port: None,
            ..d.flow
        },
        Point {
            totals: Counters {
                up: None,
                ..d.flow.totals
            },
            ..d.flow
        },
    ] {
        no(flow, &[Decision { flow, ..d }], &[flow]);
    }
}
