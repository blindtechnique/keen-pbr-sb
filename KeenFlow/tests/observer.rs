use keenflow::{input, pcap, Counters, Frame, Kind, Observer, Point};

fn tick(o: &mut Observer, t: u64, up: Option<u64>, rx: u64) -> Vec<Kind> {
    let mut out = vec![];
    o.sample(
        &Frame {
            ms: t,
            rows: vec![Point {
                id: 1,
                server: 1,
                totals: Counters {
                    tx: up.unwrap_or_default() / 900,
                    up,
                    rx,
                },
                ..Default::default()
            }],
            ..Default::default()
        },
        |e| out.push(e.kind),
    );
    out
}
#[test]
fn silent_after_demand_once_then_growth() {
    let mut o = Observer::default();
    tick(&mut o, 100, Some(0), 100);
    tick(&mut o, 1100, Some(12500), 100);
    assert_eq!(tick(&mut o, 1599, Some(12500), 100), vec![]);
    assert_eq!(tick(&mut o, 1600, Some(12500), 100), vec![Kind::Waiting]);
    assert!(tick(&mut o, 2000, Some(12500), 100).is_empty());
    assert_eq!(
        tick(&mut o, 2400, Some(12500), 700000),
        vec![Kind::Recovered]
    );
}
#[test]
fn idle_and_unreported_upload_never_alarm() {
    let mut o = Observer::default();
    for i in 1..160 {
        assert!(tick(&mut o, i * 1000, None, 150000).is_empty());
    }
    assert_eq!(o.tracked(), 1);
    o.sample(
        &Frame {
            ms: 300000,
            ..Default::default()
        },
        |_| panic!(),
    );
    assert_eq!(o.tracked(), 0);
}
#[test]
fn missing_samples_or_reset_cannot_create_a_timeout() {
    let mut o = Observer::default();
    tick(&mut o, 100, Some(0), 0);
    tick(&mut o, 400, Some(15000), 30);
    assert!(tick(&mut o, 4100, Some(15000), 30).is_empty());
    tick(&mut o, 5000, Some(26000), 50);
    assert!(tick(&mut o, 5600, Some(0), 30).is_empty());
}
#[test]
fn ongoing_transfer_is_not_a_silent_host() {
    let mut o = Observer::default();
    tick(&mut o, 100, Some(0), 0);
    tick(&mut o, 200, Some(12500), 1000);
    let observed: Vec<_> = (1..=15)
        .flat_map(|i| tick(&mut o, 200 + 100 * i, Some(12500), 60000 * i))
        .collect();
    assert_eq!(observed, vec![Kind::Sustained]);
}

#[test]
fn tiny_control_and_fast_delivery_are_quiet() {
    let mut o = Observer::default();
    tick(&mut o, 100, Some(0), 100);
    tick(&mut o, 400, Some(3800), 100);
    assert!(tick(&mut o, 1100, Some(3800), 100).is_empty());
    tick(&mut o, 2100, Some(18000), 101);
    assert!(tick(&mut o, 2150, Some(18000), 2000000).is_empty());
    assert!(tick(&mut o, 2700, Some(18000), 2000000).is_empty());
}
#[test]
fn duplicate_and_out_of_order_frames_are_rejected() {
    for data in [
        "F 1 1\nF 2 0",
        "F 1 1\nP 1 1 udp 0 0 0 live 0\nP 1 2 udp 0 0 0 live 0",
        "F 2 3\nP 10 5 udp 10 - 101 bad 1",
    ] {
        assert!(input::read(data.as_bytes(), |_| {}).is_err());
    }
}
#[test]
fn truncated_and_unknown_pcaps_are_rejected() {
    assert!(pcap::extract(&[0u8; 24][..], Vec::new(), Vec::new()).is_err());
    let mut b = [0u8; 25];
    b[..8].copy_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]);
    b[20] = 101;
    assert!(pcap::extract(&b[..], Vec::new(), Vec::new()).is_err());
}
