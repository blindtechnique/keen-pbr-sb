//! PCAPdroid classic PCAP reader. Only raw IPv4/IPv6 packet metadata leaves this module.
use crate::{Counters, CAP};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};

#[derive(PartialOrd, Ord, PartialEq, Eq)]
struct Key {
    client: u128,
    port: u16,
    server: u128,
    tcp: bool,
    v6: bool,
}
struct Packet {
    key: Key,
    incoming: bool,
    len: u64,
}
fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn ip(b: &[u8]) -> u128 {
    b.iter().fold(0, |v, x| v * 256 + u128::from(*x))
}
fn parse(b: &[u8]) -> Option<Packet> {
    let ver = b.first()? >> 4;
    let (a, z, l, proto, off) = match ver {
        4 if b.len() >= 20 && be16(&b[6..]) & 0x3fff == 0 && b[0] & 15 >= 5 => (
            ip(&b[12..16]),
            ip(&b[16..20]),
            be16(&b[2..]) as usize,
            b[9],
            (b[0] & 15) as usize * 4,
        ),
        6 if b.len() >= 40 => (
            ip(&b[8..24]),
            ip(&b[24..40]),
            40 + be16(&b[4..]) as usize,
            b[6],
            40,
        ),
        _ => return None,
    };
    let tcp = match proto {
        6 => true,
        17 => false,
        _ => return None,
    };
    if l < off + if tcp { 20 } else { 8 } || b.len() < off + 4 {
        return None;
    }
    let (sp, dp) = (be16(&b[off..]), be16(&b[off + 2..]));
    let (client, port, server, incoming) = match (sp, dp) {
        (443, 443) => return None,
        (443, p) => (z, p, a, true),
        (p, 443) => (a, p, z, false),
        _ => return None,
    };
    Some(Packet {
        key: Key {
            client,
            port,
            server,
            tcp,
            v6: ver == 6,
        },
        incoming,
        len: l as u64,
    })
}

struct Trace {
    id: u32,
    sid: u32,
    at: u64,
    last: u64,
    totals: Counters,
}
#[derive(Default)]
struct Capture {
    flows: BTreeMap<Key, Trace>,
    clients: BTreeMap<(bool, u128), u32>,
    aliases: BTreeMap<(bool, u128, u128), u32>,
    next: u32,
    peak: usize,
    frames: u64,
}

impl Capture {
    fn observe(&mut self, p: Packet, t: u64) -> io::Result<()> {
        if !self.flows.contains_key(&p.key) {
            if self.flows.len() >= CAP || self.aliases.len() >= 4096 {
                return Err(io::Error::other("too many simultaneous flows or endpoints"));
            }
            self.next += 1;
        }
        let count = self.aliases.len() as u32 + 1;
        let client = self.clients.len() as u32 + 1;
        self.clients
            .entry((p.key.v6, p.key.client))
            .or_insert(client);
        let sid = *self
            .aliases
            .entry((p.key.v6, p.key.client, p.key.server))
            .or_insert(count);
        let f = self.flows.entry(p.key).or_insert(Trace {
            id: self.next,
            sid,
            at: t,
            last: t,
            totals: Counters {
                up: Some(0),
                ..Default::default()
            },
        });
        if p.incoming {
            f.totals.rx += p.len
        } else {
            f.totals.tx += 1;
            *f.totals.up.as_mut().unwrap() += p.len
        }
        f.last = t;
        self.peak = self.peak.max(self.flows.len());
        Ok(())
    }

    fn emit(&mut self, t: u64, slow: &mut impl Write, fast: &mut impl Write) -> io::Result<()> {
        self.flows.retain(|_, f| t - f.last < 120_000);
        self.frames += 1;
        writeln!(fast, "F {t} {t}")?;
        let sec = t / 1000;
        if t % 1000 == 0 {
            writeln!(slow, "B {sec} {t}")?;
        }
        for (k, f) in &self.flows {
            let Counters { tx, up, rx } = f.totals;
            let (id, up, sid) = (f.id, up.unwrap(), f.sid);
            let mode = if k.tcp { "tcp" } else { "udp" };
            // Within the retention window this key includes the client port.
            let client = self.clients[&(k.v6, k.client)];
            writeln!(
                fast,
                "P {id} {sid} {mode} {tx} {up} {rx} live 0 {id} - {client}"
            )?;
            if t % 1000 == 0 {
                let start = f.at / 1000 + 1;
                if sec == start {
                    writeln!(slow, "V {id} phone S{sid} {mode} 1 {start}")?;
                }
                writeln!(slow, "C {sec} {id} {tx} {rx}\nU {sec} {id} {up}")?;
            }
        }
        Ok(())
    }
}

#[derive(Default, Debug)]
pub struct Stats {
    pub records: u64,
    pub selected: u64,
    pub truncated: u64,
    pub older: u64,
    pub peak: usize,
    pub flows: u32,
    pub frames: u64,
}

pub fn extract(mut r: impl Read, mut slow: impl Write, mut fast: impl Write) -> io::Result<Stats> {
    extract_at(&mut r, &mut slow, &mut fast, 100)
}

pub fn extract_at(
    mut r: impl Read,
    mut slow: impl Write,
    mut fast: impl Write,
    step: u64,
) -> io::Result<Stats> {
    if !matches!(step, 20 | 100 | 200 | 500 | 1000) {
        return Err(io::Error::other(
            "step must be 20, 100, 200, 500 or 1000 ms",
        ));
    }
    let mut hdr = [0u8; 24];
    r.read_exact(&mut hdr)?;
    let le = |b: &[u8]| u32::from_le_bytes(b[..4].try_into().unwrap());
    if le(&hdr) != 0xa1b2c3d4 || le(&hdr[20..]) != 101 || hdr[4..8] != [2, 0, 4, 0] {
        return Err(io::Error::other(
            "expected little-endian classic PCAP 2.4, microseconds, LINKTYPE_RAW",
        ));
    }
    let mut stats = Stats::default();
    let mut state = Capture::default();
    let mut rec = [0u8; 16];
    let mut buf = vec![0u8; 65536];
    let mut next = 0;
    let mut last = 0;
    loop {
        if r.read(&mut rec[..1])? == 0 {
            break;
        }
        r.read_exact(&mut rec[1..])?;
        let (cap, orig) = (le(&rec[8..]) as usize, le(&rec[12..]) as usize);
        let micro = le(&rec[4..]);
        if cap > buf.len() || cap > orig || micro >= 1_000_000 {
            return Err(io::Error::other("invalid PCAP record"));
        }
        r.read_exact(&mut buf[..cap])?;
        stats.records += 1;
        if cap < orig {
            stats.truncated += 1;
        }
        let t = u64::from(le(&rec)) * 1000 + u64::from(micro / 1000);
        if t < last {
            stats.older += 1;
        }
        let t = t.max(last);
        if next == 0 {
            next = (t / step + 1) * step;
        }
        if t > next + 3_600_000 {
            return Err(io::Error::other("PCAP gap over one hour"));
        }
        last = t;
        while next <= t {
            state.emit(next, &mut slow, &mut fast)?;
            next += step;
        }
        if let Some(p) = parse(&buf[..cap]).filter(|p| p.len <= orig as u64) {
            stats.selected += 1;
            state.observe(p, t)?;
        }
    }
    // Do not turn the end of capture into a synthetic idle period.
    slow.flush()?;
    fast.flush()?;
    stats.flows = state.next;
    stats.peak = state.peak;
    stats.frames = state.frames;
    Ok(stats)
}
