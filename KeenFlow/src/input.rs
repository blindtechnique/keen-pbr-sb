use crate::{Counters, Frame, Point, CAP};
use std::io::{self, BufRead};

fn number(word: &str) -> io::Result<u64> {
    word.parse()
        .map_err(|_| io::Error::other("expected unsigned number"))
}
fn small(word: &str) -> io::Result<u32> {
    u32::try_from(number(word)?).map_err(|_| io::Error::other("oversized identifier"))
}

pub fn read(r: impl BufRead, submit: impl FnMut(Frame)) -> io::Result<()> {
    frames(r.lines(), submit)
}

/// One client's anonymous, chronological B/V/C/U router snapshots. Only the
/// tuple exporter guarantees that its ids encode (peer, source port, protocol).
/// Ordinary samples and old shadow ids carry no port evidence.
pub fn samples(r: impl BufRead, tuple_ids: bool, mut submit: impl FnMut(Frame)) -> io::Result<()> {
    use std::collections::BTreeMap;
    let bad = || io::Error::other("invalid router sample");
    let mut peers = BTreeMap::new();
    let mut current: Option<Frame> = None;
    for line in r.lines() {
        let line = line?;
        if line.len() > 512 {
            return Err(bad());
        }
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        match fields.as_slice() {
            ["B", stamp, ms] => {
                let wall = number(stamp)?.checked_mul(1000).ok_or_else(bad)?;
                let ms = number(ms)?;
                if let Some(old) = current.take() {
                    if ms <= old.ms || wall < old.wall {
                        return Err(bad());
                    }
                    submit(old);
                }
                current = Some(Frame {
                    ms,
                    wall,
                    ..Frame::default()
                });
            }
            ["V", id, "phone", server, proto, _, _] if matches!(*proto, "udp" | "tcp") => {
                let id = small(id)?;
                let server = small(server.strip_prefix('S').ok_or_else(bad)?)?;
                if id == 0
                    || server == 0
                    || peers.len() >= 4096
                    || peers.insert(id, (server, *proto == "tcp")).is_some()
                {
                    return Err(bad());
                }
            }
            ["C", stamp, id, tx, rx] => {
                let f = current.as_mut().ok_or_else(bad)?;
                let id = small(id)?;
                let &(server, tcp) = peers.get(&id).ok_or_else(bad)?;
                if f.wall / 1000 != number(stamp)? {
                    return Err(bad());
                }
                let (tx, rx) = (number(tx)?, number(rx)?);
                // A conntrack walk can repeat a row. A conflicting duplicate
                // cannot safely be used as evidence in either direction.
                if let Some(old) = f.rows.iter().find(|p| p.id == id) {
                    if (old.totals.tx, old.totals.rx) != (tx, rx) {
                        return Err(bad());
                    }
                    continue;
                }
                if f.rows.len() >= CAP {
                    return Err(bad());
                }
                f.rows.push(Point {
                    id,
                    server,
                    tcp,
                    port: (tuple_ids && !tcp).then_some(id),
                    totals: Counters { tx, rx, up: None },
                    ..Point::default()
                });
            }
            ["U", stamp, id, up] => {
                let f = current.as_mut().ok_or_else(bad)?;
                let id = small(id)?;
                let p = f.rows.iter_mut().find(|p| p.id == id).ok_or_else(bad)?;
                let up = number(up)?;
                if f.wall / 1000 != number(stamp)?
                    || p.totals.up.replace(up).is_some_and(|old| old != up)
                {
                    return Err(bad());
                }
            }
            _ => return Err(bad()),
        }
    }
    submit(current.ok_or_else(bad)?);
    Ok(())
}

/// Replay the primary counters from one watch generation. Never feed recorded
/// decisions, priority receipts, or incomplete midpoints into the classifier.
pub fn shadow(r: impl BufRead, submit: impl FnMut(Frame)) -> io::Result<()> {
    let mut started = false;
    let lines = r.lines().filter_map(|line| {
        let line = match line {
            Ok(line) if line.len() <= 512 => line,
            Err(e) => return Some(Err(e)),
            _ => return Some(Err(io::Error::other("oversized shadow row"))),
        };
        let parts: Vec<_> = line.split_ascii_whitespace().collect();
        match &parts[..] {
            ["GEN", _] if !started => {
                started = true;
                None
            }
            ["B", stamp, ms] => {
                started = true;
                Some(number(stamp).and_then(|s| {
                    s.checked_mul(1000)
                        .map(|w| format!("F {w} {ms}"))
                        .ok_or_else(|| io::Error::other("invalid shadow time"))
                }))
            }
            ["C", id, server, proto, slot, tx, up, rx, port @ ..] if port.len() <= 1 => {
                Some(Ok(format!(
                    "P {id} {server} {proto} {tx} {up} {rx} live 0 {} {slot}",
                    port.first().unwrap_or(&"-")
                )))
            }
            ["GEN" | "B" | "C", ..] => Some(Err(io::Error::other(
                "expected a single valid shadow generation",
            ))),
            _ => None,
        }
    });
    frames(lines, submit)
}

fn frames(
    lines: impl Iterator<Item = io::Result<String>>,
    mut submit: impl FnMut(Frame),
) -> io::Result<()> {
    let bad = || io::Error::other("invalid normalized frame");
    let mut last = None::<Frame>;
    for line in lines {
        let line = line?;
        if line.len() > 512 {
            return Err(bad());
        }
        let parts: Vec<_> = line.split_ascii_whitespace().collect();
        match &parts[..] {
            ["F", wall, ms, stats @ ..] if stats.len() == 8 || stats.is_empty() => {
                let mut frame = Frame {
                    wall: number(wall)?,
                    ms: number(ms)?,
                    ..Default::default()
                };
                if let Some(f) = last.take() {
                    if frame.ms <= f.ms || frame.wall < f.wall {
                        return Err(bad());
                    }
                    submit(f);
                }
                for (i, pair) in stats.chunks_exact(2).enumerate() {
                    if pair != ["-", "-"] {
                        frame.marks[i] = Some((number(pair[0])?, number(pair[1])?));
                    }
                }
                last = Some(frame);
            }
            ["P", id, server, proto, tx, up, rx, mode, fast, port @ ..] => {
                let f = last.as_mut().ok_or_else(bad)?;
                let id = small(id)?;
                if f.rows.len() >= CAP
                    || !matches!(*proto, "udp" | "tcp")
                    || !matches!(*mode, "live" | "slow")
                    || !matches!(*fast, "0" | "1")
                    || f.rows.iter().any(|p| p.id == id)
                {
                    return Err(bad());
                }
                f.rows.push(Point {
                    id,
                    server: small(server)?,
                    client: match port {
                        [_, _, client] => small(client).ok().filter(|v| *v != 0).ok_or_else(bad)?,
                        [] | [_] | [_, _] => 0,
                        _ => return Err(bad()),
                    },
                    variant: match port.get(1).copied() {
                        None | Some("-" | "0") => None,
                        Some(s) => Some(s.parse::<u16>().ok().filter(|v| *v != 0).ok_or_else(bad)?),
                    },
                    port: match port {
                        [] | ["-", ..] => None,
                        [s, ..] => Some(small(s).ok().filter(|v| *v > 0).ok_or_else(bad)?),
                    },
                    tcp: *proto == "tcp",
                    fast: *fast == "1",
                    slow: *mode == "slow",
                    totals: Counters {
                        tx: number(tx)?,
                        rx: number(rx)?,
                        up: if *up == "-" { None } else { Some(number(up)?) },
                    },
                });
            }
            _ => return Err(bad()),
        }
    }
    submit(last.ok_or_else(bad)?);
    Ok(())
}
