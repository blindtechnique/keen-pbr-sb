//! Passive evaluation of *actual* leases. Neither a writer acknowledgement
//! nor a hit in a shared rule is evidence of playback on this device.
use crate::{Frame, Point, CAP};
use std::{
    collections::BTreeMap,
    io::{self, Write},
};

const MEDIA: u64 = 128 * 1024;
const BULK: u64 = 512 * 1024;
const FOLLOW: u64 = 30_000;

/// One cumulative rule per transport, shared by every address and window.
/// A delta has no flow ID. Never derive packet counts from the K receipts.
#[derive(Default)]
pub struct RuleMeter {
    previous: [Option<(u64, u64, u64)>; 2],
}

impl RuleMeter {
    pub fn record(&mut self, frame: u64, row: &str, out: &mut impl Write) -> io::Result<()> {
        let mut fields = row.split_ascii_whitespace();
        if fields.next() != Some("Y") {
            return Ok(());
        }
        let Some(ms) = fields.next().and_then(|v| v.parse::<u64>().ok()) else {
            return Ok(());
        };
        let Some(proto @ ("udp" | "tcp")) = fields.next() else {
            return Ok(());
        };
        let mut number = || fields.next()?.parse::<u64>().ok();
        let (Some(n), Some(bytes)) = (number(), number()) else {
            return Ok(());
        };
        let prev = &mut self.previous[usize::from(proto == "tcp")];
        if fields.next().is_some()
            || ms == 0
            || ms > frame
            || frame - ms > 1500
            || prev.is_some_and(|(last, _, _)| ms <= last)
        {
            return Ok(());
        }
        writeln!(out, "Y {ms} {proto} {n} {bytes}")?;
        if let Some((last, count, size)) = prev.replace((ms, n, bytes)) {
            if ms - last > RULE_FRESHNESS || n < count || bytes < size {
                writeln!(out, "RULE_GAP {ms} {proto}")?;
            } else if n > count {
                writeln!(
                    out,
                    "RULE_DELTA {last} {ms} {proto} {} {}",
                    n - count,
                    bytes - size
                )?;
            }
        }
        Ok(())
    }
}

// Reads are demand-driven. Don't charge an old, idle rule to a new session.
const RULE_FRESHNESS: u64 = 8_000;

#[derive(Clone, Copy)]
struct Window {
    start: u64,
    point: Point,
    sibling: Option<(u32, u64)>,
}

#[derive(Default)]
pub struct Delivery {
    last: u64,
    previous: BTreeMap<u32, Point>,
    active: BTreeMap<u32, Window>,
    waiting: BTreeMap<u32, Window>,
}

fn follows(a: Point, b: Point) -> bool {
    a.id == b.id
        && a.client == b.client
        && a.server == b.server
        && a.server != 0
        && a.tcp == b.tcp
        && a.port == b.port
        && a.port.unwrap_or(0) != 0
        && b.totals.tx >= a.totals.tx
        && b.totals.rx >= a.totals.rx
        && b.totals.up.zip(a.totals.up).is_some_and(|(b, a)| b >= a)
}

impl Delivery {
    pub fn finish(&mut self, out: &mut impl Write) -> io::Result<()> {
        for (id, w) in &self.active {
            writeln!(out, "EFFECT {} {id} {} unknown - -", w.start, self.last)?;
        }
        *self = Self::default();
        Ok(())
    }

    pub fn sample(
        &mut self,
        f: &Frame,
        receipts: &[(&str, u32, u64)],
        out: &mut impl Write,
    ) -> io::Result<()> {
        let t = f.ms;
        if t <= self.last {
            return Ok(());
        }
        if t - self.last > 1500 {
            self.finish(out)?
        }
        self.last = t;
        let mut current = BTreeMap::new();
        for &p in &f.rows {
            if current.len() >= CAP
                || current.insert(p.id, p).is_some()
                || f.rows[0].client != p.client
            {
                self.finish(out)?;
                return Ok(());
            }
        }
        // A cumulative first observation (or reappearing id) is not a
        // transfer. Use only a measured, continuous, single-tick burst.
        let delta = |p: Point| {
            self.previous
                .get(&p.id)
                .filter(|&&b| follows(b, p))
                .map(|b| p.totals.rx - b.totals.rx)
        };
        let bulk = current
            .values()
            .filter_map(|&p| {
                let bytes = delta(p)?;
                (bytes >= BULK).then_some((p.id, bytes))
            })
            .max_by_key(|q| q.1);
        let check = |w: &Window| {
            let p = *current.get(&w.point.id)?;
            if !follows(w.point, p) {
                return None;
            }
            delta(p)?;
            Some(p.totals.rx - w.point.totals.rx)
        };
        let mut resumed = Vec::new();
        self.waiting.retain(|&id, w| {
            let Some(bytes) = check(w) else { return false };
            if t - w.start > FOLLOW {
                return false;
            }
            let progress = if bytes >= MEDIA {
                Some((id, bytes))
            } else {
                bulk.filter(|q| q.0 != id)
            };
            if let Some((peer, size)) = progress {
                resumed.push((w.start, id, peer, size));
                return false;
            }
            true
        });
        for (start, id, peer, size) in resumed {
            let kind = if peer == id { "same" } else { "other" };
            writeln!(out, "RECOVERY {start} {id} {t} {kind} {peer} {size}")?;
        }
        let windows = std::mem::take(&mut self.active);
        for (id, mut w) in windows {
            let Some(bytes) = check(&w) else {
                writeln!(out, "EFFECT {} {id} {t} unknown - -", w.start)?;
                continue;
            };
            if let Some(other) = bulk.filter(|q| q.0 != id) {
                w.sibling = Some(other)
            }
            let status = receipts
                .iter()
                .find(|&&(k, i, _)| k == "K" && i == id)
                .map(|p| p.2);
            let replaced = receipts.contains(&("A", id, 1));
            if status.is_none() && !replaced && t - w.start < 4500 {
                self.active.insert(id, w);
                continue;
            }
            let result = match status {
                None | Some(3) => "unknown",
                Some(0) if bytes >= 4096 => "late",
                _ if bytes >= MEDIA => "media",
                _ if bytes >= 4096 => "partial",
                _ => "quiet",
            };
            let k = status.map_or("-".to_owned(), |v| v.to_string());
            writeln!(out, "EFFECT {} {id} {t} {result} {bytes} {k}", w.start)?;
            if bytes < MEDIA {
                if let Some((other, size)) = w.sibling {
                    writeln!(out, "PARALLEL {} {id} {t} {other} {size}", w.start)?;
                } else if matches!(result, "partial" | "quiet") && self.waiting.len() < CAP {
                    self.waiting.entry(id).or_insert(w);
                }
            }
        }
        for &(tag, id, ok) in receipts {
            if tag != "A" || ok != 1 {
                continue;
            }
            if let Some(&p) = current.get(&id).filter(|&&p| follows(p, p)) {
                self.active.insert(
                    id,
                    Window {
                        start: t,
                        point: p,
                        sibling: None,
                    },
                );
            } else {
                writeln!(out, "EFFECT {t} {id} {t} unknown - -")?;
            }
        }
        self.previous = current;
        Ok(())
    }
}
