//! Read-only by default. Opt-in emits only a bounded local QoS vote.
use keenflow::delivery::{Delivery, RuleMeter};
use keenflow::experiment::{Choice, Experiment, Vote};
use keenflow::{device::Device, Counters, Frame, Point};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const COUNTERS: &str = "/var/run/keen-pbr-video";
const HISTORY: &str = "/var/run/keen-pbr-nfqws/video-history-v1";
const WATCH: &str = "/var/run/keen-pbr-nfqws/video-watch";
const ACTIVITY: &str = "/var/run/keen-pbr-nfqws/activity";
const LIMIT: u64 = 65536;

// Separate from the nfqws-owned directory. The receiver only accepts
// root-owned regular files. Never truncate/follow an existing temp file.
#[cfg(all(unix, not(test)))]
fn publish(client: IpAddr, generation: &str, v: Vote) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let dest = "/var/run/keenflow-priority";
    let tmp = format!("{dest}.{}", std::process::id());
    let mut out = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = out
        .write_all(v.wire(generation, client).as_bytes())
        .and_then(|_| fs::rename(&tmp, dest));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[cfg(all(not(unix), not(test)))]
fn publish(_: IpAddr, _: &str, _: Vote) -> io::Result<()> {
    Err(io::Error::other("Unix collector required"))
}
#[cfg(test)]
fn publish(_: IpAddr, _: &str, _: Vote) -> io::Result<()> {
    // Test builds cannot publish to the router's filesystem.
    Ok(())
}

fn file(path: &str) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > LIMIT {
        return None;
    }
    let mut s = String::new();
    fs::File::open(path)
        .ok()?
        .take(LIMIT + 1)
        .read_to_string(&mut s)
        .ok()?;
    if s.len() as u64 > LIMIT {
        None
    } else {
        Some(s)
    }
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn fresh(t: u64, clock: u64) -> bool {
    t <= clock + 1 && clock.saturating_sub(t) <= 4
}
fn header(s: &str) -> Option<(&str, u64)> {
    let mut v = s.lines().next()?.split_whitespace();
    let g = v.next()?;
    let t = v.next()?.parse().ok()?;
    (g.len() <= 64 && g.bytes().all(|b| b.is_ascii_digit() || b == b'-') && v.next().is_none())
        .then_some((g, t))
}
#[derive(Clone, Copy)]
struct Link {
    peer: IpAddr,
    tcp: bool,
    slot: u16,
}
fn link(line: &str, client: IpAddr) -> Option<(u32, Link)> {
    let mut w = line.split_ascii_whitespace();
    let id = w.next()?.parse().ok()?;
    if w.next()?.parse::<IpAddr>().ok()? != client {
        return None;
    }
    let peer = w.next()?.parse().ok()?;
    let tcp = match (w.next()?, w.next()?) {
        ("tcp", "gv_tcp") => true,
        ("udp", "yt_quic") => false,
        _ => return None,
    };
    let slot = w.next()?.parse().ok()?;
    Some((id, Link { peer, tcp, slot }))
}
// An optional lease list, never a substitute for the primary counters.
// The header order here is the reverse of video-history-v1.
fn source_ports(
    watch: &str,
    generation: &str,
    clock: u64,
    client: IpAddr,
    allowed: &BTreeMap<u32, Link>,
) -> BTreeMap<u32, u16> {
    let mut ports = BTreeMap::new();
    let mut lines = watch.lines();
    let mut h = lines.next().unwrap_or("").split_ascii_whitespace();
    if !h
        .next()
        .and_then(|v| v.parse().ok())
        .is_some_and(|t| fresh(t, clock))
        || h.next() != Some(generation)
        || h.next().is_some()
    {
        return ports;
    }
    for row in lines {
        let mut f = row.split_ascii_whitespace();
        let Some(id) = f.next().and_then(|v| v.parse::<u32>().ok()) else {
            continue;
        };
        let Some(link) = allowed.get(&id) else {
            continue;
        };
        if f.next().and_then(|v| v.parse().ok()) != Some(client) {
            continue;
        }
        let Some(port) = f
            .next()
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|p| *p > 0)
        else {
            continue;
        };
        if f.next().and_then(|v| v.parse().ok()) != Some(link.peer)
            || !matches!(
                (link.tcp, f.next()),
                (false, None | Some("udp")) | (true, Some("tcp"))
            )
        {
            continue;
        }
        ports.entry(id).and_modify(|p| *p = 0).or_insert(port);
    }
    ports.retain(|_, p| *p != 0);
    ports
}

#[derive(Default)]
struct Shadow {
    experiment: Option<Experiment>,
    pending: BTreeMap<(u64, u32), Instant>,
    delivery: Delivery,
    rules: RuleMeter,
    detector: Device,
    generation: String,
    servers: BTreeMap<IpAddr, u32>,
    ports: BTreeMap<(u32, u16), u32>,
    last: u64,
    frames: u64,
    rows: u64,
    decisions: u64,
    grants: u64,
    seen: BTreeSet<String>,
    mid: BTreeMap<u32, u64>,
}
impl Shadow {
    fn expire(&mut self, reason: Option<&str>, out: &mut impl Write) -> io::Result<()> {
        let mut result = Ok(());
        self.pending.retain(|(sample, id), started| {
            if reason.is_none() && started.elapsed() < Duration::from_secs(3) {
                return true;
            }
            if result.is_ok() {
                result = writeln!(
                    out,
                    "ACK {sample} {id} - {}",
                    reason.unwrap_or("no_receipt")
                );
            }
            false
        });
        result
    }

    fn feed(
        &mut self,
        client: IpAddr,
        clock: u64,
        history: &str,
        raw: &str,
        watch: &str,
        out: &mut impl Write,
    ) -> io::Result<()> {
        let (Some((generation, stamp)), Some((g, epoch))) = (header(raw), header(history)) else {
            return Ok(());
        };
        if generation != g || !fresh(stamp, clock) || !fresh(epoch, clock) {
            return Ok(());
        }
        if self.generation != generation {
            self.expire(Some("generation_changed"), out)?;
            self.delivery.finish(out)?;
            self.rules = RuleMeter::default();
            self.generation = generation.to_string();
            self.detector = Device::default();
            if let Some(policy) = &mut self.experiment {
                self.detector.retry_demand = policy.reset();
            }
            self.mid.clear();
            self.servers.clear();
            self.ports.clear();
            self.seen.clear();
            self.last = 0;
            writeln!(out, "GEN {clock}")?;
        }
        let mut allowed = BTreeMap::new();
        let mut duplicate = BTreeSet::new();
        for (id, m) in history.lines().skip(1).filter_map(|s| link(s, client)) {
            if allowed.insert(id, m).is_some() {
                duplicate.insert(id);
            }
        }
        for id in duplicate {
            allowed.remove(&id);
        }
        let ports = source_ports(watch, generation, clock, client, &allowed);
        let mut ms = 0;
        let mut points = BTreeMap::new();
        let mut up = BTreeMap::new();
        let mut receipts = vec![];
        let mut acknowledgements = vec![];
        let mut mid = vec![];
        for s in raw.lines().skip(1) {
            let mut fields = s.split_ascii_whitespace();
            let Some(tag) = fields.next() else { continue };
            if tag == "M" {
                ms = fields
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                continue;
            }
            let key = if tag.as_bytes()[0].is_ascii_digit() {
                Some(tag)
            } else {
                fields.next()
            };
            let Some(id) = key.and_then(|v| v.parse::<u32>().ok()) else {
                continue;
            };
            // A disappearing flow can still have a receipt. Acknowledge
            // only a proposal emitted for this client in this generation.
            if tag == "Z" {
                if let (Some(sample), Some(reason), None) = (
                    fields.next().and_then(|v| v.parse::<u64>().ok()),
                    fields.next(),
                    fields.next(),
                ) {
                    if reason.len() <= 24
                        && reason.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    {
                        acknowledgements.push((sample, id, reason));
                    }
                }
                continue;
            }
            let Some(info) = allowed.get(&id) else {
                continue;
            };
            let Some(val) = fields.next().and_then(|v| v.parse::<u64>().ok()) else {
                continue;
            };
            match tag {
                "U" => {
                    if up.insert(id, val).is_some() {
                        return Ok(());
                    }
                }
                "A" | "K" | "V" if val <= 7 => receipts.push((tag, id, val)),
                "P" | "F" => {
                    if let Some(rx) = fields.next().and_then(|v| v.parse::<u64>().ok()) {
                        mid.push((id, val, rx));
                    }
                }
                _ if tag.as_bytes()[0].is_ascii_digit() => {
                    let Some(rx) = fields.next().and_then(|v| v.parse::<u64>().ok()) else {
                        continue;
                    };
                    if points.insert(id, (*info, val, rx)).is_some() {
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
        if ms == 0 || ms < self.last {
            return Ok(());
        }
        for (id, m, rx) in mid {
            if m > self.mid.get(&id).copied().unwrap_or(0) && self.mid.len() < 1024 {
                self.mid.insert(id, m);
                writeln!(out, "MID {m} {id} {rx}")?;
            }
        }
        if self.last == ms {
            return Ok(());
        }
        self.last = ms;
        if self.experiment.is_some() {
            for row in raw.lines().filter(|s| s.starts_with("Y ")) {
                self.rules.record(ms, row, out)?;
            }
        }
        for (sample, id, reason) in acknowledgements {
            if sample < ms && self.pending.remove(&(sample, id)).is_some() {
                writeln!(out, "ACK {sample} {id} {ms} {reason}")?;
            }
        }
        let mut frame = Frame {
            ms,
            wall: stamp * 1000,
            ..Frame::default()
        };
        if !points.is_empty() || !receipts.is_empty() {
            writeln!(out, "B {stamp} {ms}")?;
            self.frames += 1;
        }
        for (id, (link, tx, rx)) in points {
            if self.servers.len() >= 1024 && !self.servers.contains_key(&link.peer) {
                continue;
            }
            let key = self.servers.len() as u32 + 1;
            let server = *self.servers.entry(link.peer).or_insert(key);
            let tcp = link.tcp;
            let port = ports.get(&id).and_then(|&port| {
                let key = (server, port);
                let next = self.ports.len() as u32 + 1;
                if next > 2048 {
                    return self.ports.get(&key).copied();
                }
                Some(*self.ports.entry(key).or_insert(next))
            });
            let suffix = port.map_or_else(String::new, |v| format!(" {v}"));
            let upload = up.get(&id).copied();
            let protocol = if tcp { "tcp" } else { "udp" };
            let u = upload.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
            writeln!(
                out,
                "C {id} {server} {protocol} {} {tx} {u} {rx}{suffix}",
                link.slot
            )?;
            self.rows += 1;
            frame.rows.push(Point {
                id,
                client: 0,
                server,
                tcp,
                port,
                variant: (link.slot > 0).then_some(link.slot),
                totals: Counters { tx, up: upload, rx },
                ..Point::default()
            });
        }
        for &(k, id, v) in &receipts {
            if k == "A" && v == 1 {
                self.grants += 1;
            }
            writeln!(out, "{k} {ms} {id} {v}")?;
        }
        let mut alerts = Vec::new();
        let mut decisions = Vec::new();
        self.detector
            .sample(&frame, |e| alerts.push(e), |d| decisions.push(d));
        if let Some(experiment) = &mut self.experiment {
            // Header clocks are second-resolution liveness checks only.
            // Live validates the exact preceding monotonic tick, its age
            // (<=1500 ms), owner and counters before any lease can change.
            match experiment.choose(&frame, &decisions) {
                Choice::Idle => {}
                Choice::Delegate(id, why) => writeln!(out, "SKIP {ms} {id} {why}")?,
                Choice::Offer(vote) => {
                    let id = vote.point.id;
                    if self.detector.detector.refused != 0 || self.detector.mixed {
                        writeln!(out, "SKIP {ms} {id} incomplete")?;
                    } else if publish(client, generation, vote).is_err() {
                        writeln!(out, "SKIP {ms} {id} publish_error")?;
                    } else {
                        self.pending.insert((ms, id), Instant::now());
                        writeln!(out, "OFFER {ms} {id}")?;
                        writeln!(out, "AGE {ms} {id} {clock} {stamp} {epoch}")?;
                    }
                }
            }
            self.delivery.sample(&frame, &receipts, out)?;
        }
        for d in decisions {
            writeln!(out, "G {ms} {d}")?;
        }
        for e in alerts {
            self.decisions += 1;
            writeln!(out, "D {ms} {} {:?} {} {}", e.id, e.signal, e.age, e.bytes)?;
        }
        Ok(())
    }

    // The existing rotator's summary is per endpoint, not per viewer.
    // Report only matching video peers. Do not count these as flow receipts.
    fn events(
        &mut self,
        raw: &str,
        since: u64,
        clock: u64,
        out: &mut impl Write,
    ) -> io::Result<()> {
        let mut lines = raw.lines();
        if self.generation.is_empty() || lines.next() != Some(self.generation.as_str()) {
            return Ok(());
        }
        let mut seen = BTreeSet::new();
        for line in lines.take(32) {
            let mut w = line.split_ascii_whitespace();
            let Some(t) = w.next().and_then(|v| v.parse::<u64>().ok()) else {
                continue;
            };
            if t < since || !fresh(t, clock) {
                continue;
            }
            let pool = w.next();
            let Some(id) = w
                .next()
                .and_then(|v| v.parse::<IpAddr>().ok())
                .and_then(|ip| self.servers.get(&ip))
            else {
                continue;
            };
            let proto = match (pool, w.next()) {
                (Some("gv_tcp"), Some("tcp")) => "tcp",
                (Some("yt_quic"), Some("udp")) => "udp",
                _ => continue,
            };
            let Some(from) = w.next().and_then(|v| v.parse::<u16>().ok()) else {
                continue;
            };
            let Some(to) = w.next().and_then(|v| v.parse::<u16>().ok()) else {
                continue;
            };
            let Some(reason) = w.next() else { continue };
            if reason.len() > 48
                || !reason
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
            {
                continue;
            }
            let key = format!("L {t} {id} {proto} {from} {to} {reason}");
            if !self.seen.contains(&key) && !seen.contains(&key) {
                writeln!(out, "{key}")?;
            }
            seen.insert(key);
        }
        self.seen = seen;
        Ok(())
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (client, seconds, experiment) = match args.as_slice() {
        [client, seconds] => (client, seconds, None),
        [client, seconds, flag] if flag == "--experimental" => {
            (client, seconds, Some(Experiment::default()))
        }
        [client, seconds, flag] if flag == "--experimental-retry" => {
            (client, seconds, Some(Experiment::with_retry()))
        }
        _ => return Err("keenflow-watch DEVICE_IP SECONDS [--experimental|--experimental-retry]".into()),
    };
    let client = client.parse::<IpAddr>()?;
    if experiment.is_some() && !matches!(client,IpAddr::V4(ip) if ip.is_private()) {
        return Err("experimental mode requires a private IPv4 client".into());
    }
    let duration = seconds.parse::<u64>()?;
    if !(1..=1200).contains(&duration) {
        return Err("duration must be 1..1200 seconds".into());
    }
    let timer = Instant::now();
    let since = now();
    let mut observer = Shadow {
        experiment,
        ..Shadow::default()
    };
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut tick = 0;
    let mut prior = String::new();
    writeln!(out, "START {since} {duration}")?;
    while timer.elapsed().as_secs() < duration {
        let clock = now();
        let data = file(COUNTERS);
        let history = file(HISTORY);
        if let (Some(raw), Some(h)) = (&data, &history) {
            if *raw != prior && fresh(header(raw).map_or(0, |(_, t)| t), clock) {
                let before = observer.last;
                let watch = file(WATCH).unwrap_or_default();
                observer.feed(client, clock, h, raw, &watch, &mut out)?;
                // Retry a rejected header pair when history catches up.
                // Never let an optional midpoint acknowledge a primary.
                if observer.last != before && observer.last != 0 {
                    prior = raw.clone();
                }
            }
        }
        observer.expire(None, &mut out)?;
        if let Some(raw) = file(ACTIVITY) {
            observer.events(&raw, since, clock, &mut out)?;
        }
        if tick % 20 == 0 {
            let resource = file("/proc/self/status").unwrap_or_default();
            let rss = resource
                .lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|s| s.split_ascii_whitespace().nth(1))
                .unwrap_or("-");
            writeln!(
                out,
                "H {clock} {} {} {} {} {} {} {rss} {}",
                data.is_some() as u8,
                history.is_some() as u8,
                observer.frames,
                observer.rows,
                observer.grants,
                observer.decisions,
                observer.detector.detector.refused
            )?;
        }
        out.flush()?;
        tick += 1;
        std::thread::sleep(Duration::from_millis(250));
    }
    observer.expire(Some("watch_ended"), &mut out)?;
    observer.delivery.finish(&mut out)?;
    writeln!(out, "END {} {} {}", now(), observer.frames, observer.rows)?;
    out.flush()?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accept_receipts_once_and_only_for_our_generation() {
        let mut s = Shadow {
            generation: "3-4".to_owned(),
            ..Shadow::default()
        };
        s.pending.insert((1000, 7), Instant::now());
        let h = "3-4 9\n";
        let ip = "192.0.2.1".parse().unwrap();
        let raw="3-4 11\nM 2000\nZ 8 1000 applied\nZ 7 1100 renewed\nZ 7 1000 unavailable\nZ 7 1000 covered\n";
        let mut out = vec![];
        s.feed(ip, 12, h, raw, "", &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "ACK 1000 7 2000 unavailable\n"
        );
        assert!(s.pending.is_empty());
        s.pending
            .insert((2000, 7), Instant::now() - Duration::from_secs(4));
        let mut out = vec![];
        s.expire(None, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "ACK 2000 7 - no_receipt\n");
    }

    // Local fixtures are anonymous and untracked. Build the actual watcher
    // inputs from counters only, using artificial address/port aliases.
    // Compare with the policy replay; never feed old decisions or labels.
    #[test]
    #[ignore = "requires local KF_REPLAY paths"]
    fn replay_headers() {
        use keenflow::input;
        let files = std::env::var("KF_REPLAY").unwrap();
        let ip = "192.0.2.1".parse().unwrap();
        for path in files.split_whitespace() {
            let mut reference = Vec::new();
            for drift in [0, 2, 4, 5] {
                let mut s = Shadow {
                    experiment: Some(Experiment::default()),
                    ..Shadow::default()
                };
                let mut out = Vec::new();
                let mut device = Device::default();
                let mut policy = Experiment::default();
                let mut expected = Vec::new();
                input::shadow(io::BufReader::new(fs::File::open(path).unwrap()), |f| {
                    let mut decisions = vec![];
                    device.sample(&f, |_| {}, |e| decisions.push(e));
                    if let Some(v) = policy.decide(&f, &decisions) {
                        expected.push(format!("OFFER {} {}", v.ms, v.point.id));
                    }
                    let clock = f.wall / 1000;
                    let epoch = clock - drift;
                    let mut h = format!("3-4 {epoch}\n");
                    let mut watch = format!("{clock} 3-4\n");
                    let mut raw = format!("3-4 {clock}\nM {}\n", f.ms);
                    for &(sample, id) in s.pending.keys() {
                        raw.push_str(&format!("Z {id} {sample} covered\n"));
                    }
                    for p in f.rows {
                        let (proto, group) = if p.tcp {
                            ("tcp", "gv_tcp")
                        } else {
                            ("udp", "yt_quic")
                        };
                        let peer = format!("198.51.100.{}", p.server);
                        let id = p.id;
                        h.push_str(&format!(
                            "{id} {ip} {peer} {proto} {group} {}\n",
                            p.variant.unwrap_or_default()
                        ));
                        let c = p.totals;
                        raw.push_str(&format!("{id} {} {}\n", c.tx, c.rx));
                        if let Some(up) = c.up {
                            raw.push_str(&format!("U {id} {up}\n"));
                        }
                        if let Some(port) = p.port {
                            watch.push_str(&format!(
                                "{id} {ip} {} {peer} {proto} live\n",
                                10000 + port
                            ));
                        }
                    }
                    s.feed(ip, clock, &h, &raw, &watch, &mut out).unwrap();
                    s.feed(ip, clock, &h, &raw, &watch, &mut out).unwrap();
                })
                .unwrap();
                let logs = String::from_utf8(out).unwrap();
                let actual = logs
                    .lines()
                    .filter(|l| l.starts_with("OFFER "))
                    .map(String::from)
                    .collect::<Vec<_>>();
                if drift == 0 {
                    reference = expected;
                }
                if drift <= 4 {
                    assert_eq!(actual, reference, "{path} at {drift}");
                    assert_eq!(logs.matches("ACK ").count() + s.pending.len(), actual.len());
                } else {
                    assert_eq!(s.frames, 0);
                    assert!(actual.is_empty())
                }
                if drift == 2 {
                    println!("{path} watcher_offers={}", actual.len());
                }
            }
        }
    }
    #[test]
    fn client_generation_clock_and_privacy() {
        let mut s = Shadow::default();
        let mut o = Vec::new();
        let ip = "192.0.2.1".parse().unwrap();
        let h="3-4 9\n1 192.0.2.1 198.51.100.1 udp yt_quic 1\n2 192.0.2.2 198.51.100.1 tcp gv_tcp 2\n";
        let raw =
            "3-4 9\n1 12 10000\n2 50 64000\nQ 1\nU 1 8000\nA 1 1\nA 2 1\nM 4000\nF 1 4500 10001\n";
        for t in [10, 10] {
            s.feed(
                ip,
                t,
                h,
                raw,
                "9 3-4\n1 192.0.2.1 45969 198.51.100.1 udp live",
                &mut o,
            )
            .unwrap();
        }
        s.feed(ip, 16, h, raw, "", &mut o).unwrap();
        s.feed(ip, 10, h, &raw.replace("3-4", "3-5"), "", &mut o)
            .unwrap();
        assert_eq!((s.grants, s.frames, s.rows), (1, 1, 1));
        let out = String::from_utf8(o).unwrap();
        assert_eq!(out.matches("MID ").count(), 1);
        assert!(out.contains("C 1 1 udp 1 12 8000 10000 1\n"));
        assert!(!out.contains("45969"));
        assert!(!out.contains("192.") && !out.contains("198.") && !out.contains("64000"));
    }
}
