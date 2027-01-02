use keenflow::adaptive::Classifier;
use keenflow::{device::Device, input, pcap, Frame, Kind, Observer};
use std::fs::{read_to_string, File};
use std::io::{self, BufReader, BufWriter};
use std::time::Instant;

fn cpu() -> io::Result<u64> {
    read_to_string("/proc/thread-self/schedstat")?
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .map_err(|_| io::Error::other("no CPU time"))
}

fn events(o: &mut Observer, f: &Frame, draw: bool) -> u64 {
    let mut fired = 0;
    o.sample(f, |e| {
        if matches!(e.kind, Kind::Waiting | Kind::Paced | Kind::Sustained) {
            fired += 1;
        }
        if draw {
            println!("{} {} {:?} {} {}", f.wall, e.id, e.kind, e.age, e.bytes);
        }
    });
    fired
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd,path] if cmd=="delivery"=>{
            // Separate post-processing pass. Never leak A/K to the policy.
            let mut receipts=std::collections::BTreeMap::<u64,Vec<_>>::new();
            for line in read_to_string(path)?.lines(){
                let fields:Vec<_>=line.split_ascii_whitespace().collect();
                if let [k @ ("A"|"K"),ms,id,val]=fields.as_slice(){
                    receipts.entry(ms.parse()?).or_default().push((
                        if *k=="A" {"A"} else {"K"},id.parse()?,val.parse()?));
                }
            }
            let mut tracker=keenflow::delivery::Delivery::default();
            let mut out=BufWriter::new(io::stdout().lock());
            let mut result=Ok(());
            input::shadow(BufReader::new(File::open(path)?),|f|{
                let events=receipts.remove(&f.ms).unwrap_or_default();
                if result.is_ok(){ result=tracker.sample(&f,&events,&mut out); }
            })?;
            result?;
            tracker.finish(&mut out)?;
            if !receipts.is_empty(){return Err("receipt without frame".into())}
        }
        [cmd,path] if cmd=="experiment" || cmd=="experiment-retry"=>{
            // Same policy as the live watcher. Does not publish votes.
            let mut device=Device::default();
            device.retry_demand=cmd=="experiment-retry";
            let mut experiment=if cmd=="experiment-retry" {keenflow::experiment::Experiment::with_retry()}
                else {keenflow::experiment::Experiment::default()};
            input::shadow(BufReader::new(File::open(path)?),|f|{
                let mut decisions=vec![];
                device.sample(&f,|_|{},|e|decisions.push(e));
                if let Some(v)=experiment.decide(&f,&decisions) {
                    print!("{}",v.wire("1-1",[192,168,10,2].into()));
                }
            })?;
            if device.mixed || device.detector.refused!=0 {return Err("incomplete replay".into())}
        }
        [cmd,kind,path,extra @ ..] if cmd=="device" && extra.len()<=1=>{
            let filter=extra.first().map(|v|v.split_once(':').ok_or("expected CLIENT:PEERS")).transpose()?;
            let client=filter.map(|(c,_)|c.parse::<u32>()).transpose()?;
            let peers=filter.map(|(_,list)|list.split(',').map(str::parse::<u32>).collect::<Result<std::collections::BTreeSet<_>,_>>()).transpose()?;
            if peers.as_ref().is_some_and(|s|s.contains(&0)){return Err("unknown peer".into())}
            let mut observer=Device::default();
            let mut rows=0;
            let mut count=0;
            let reader=BufReader::new(File::open(path)?);
            let replay=|mut f:Frame|{
                if let Some(peers)=&peers{f.rows.retain(|p|Some(p.client)==client && peers.contains(&p.server))}
                rows+=f.rows.len();count+=1;
                observer.sample(&f,|_|{},|e|println!("{} {}",f.wall,e));
            };
            match kind.as_str(){
                "shadow"=>input::shadow(reader,replay)?,
                "samples"|"tuple-samples"=>input::samples(reader,kind=="tuple-samples",replay)?,
                "frames"=>input::read(reader,replay)?,
                _=>return Err("unknown device input".into())
            }
            eprintln!("frames={count} rows={rows} refused={}",observer.detector.refused);
            if observer.mixed{return Err("multiple clients: select one CLIENT:PEERS".into())}
            if observer.detector.refused>0 || rows==0{return Err("empty or incomplete replay".into())}
        }
        [cmd, path, log, fast, rest @ ..] if cmd == "pcap" && rest.len()<=1 => {
            let step=rest.first().map_or(Ok(100), |s| s.parse::<u64>())?;
            if !matches!(step,20|100|200|500|1000){return Err("invalid step".into())}
            let r = BufReader::new(File::open(path)?);
            let log = BufWriter::new(File::create_new(log)?);
            let fast = BufWriter::new(File::create_new(fast)?);
            println!("{:?}", pcap::extract_at(r, log, fast,step)?);
        }
        [cmd,path] if matches!(cmd.as_str(),"classify"|"shadow"|"samples"|"tuple-samples")=>{
            let mut observer=Classifier::default();
            let mut rows=0;
            let mut peak=0;
            let reader=BufReader::new(File::open(path)?);
            let classify=|f:Frame|{
                rows+=f.rows.len();
                observer.sample(&f,|e|println!("{} {} {:?} {} {}",f.wall,e.id,e.signal,e.age,e.bytes));
                peak=peak.max(observer.tracked());
            };
            match cmd.as_str(){
                "shadow" => input::shadow(reader,classify)?,
                "samples"|"tuple-samples" => input::samples(reader,cmd=="tuple-samples",classify)?,
                _ => input::read(reader,classify)?
            }
            eprintln!("rows={rows} peak={peak} refused={}",observer.refused);
            if observer.refused!=0 {return Err("capacity exceeded".into())}
        }
        [cmd, path] if cmd == "observe" => {
            let mut observer = Observer::default();
            let mut peak = 0;
            let mut rows = 0;
            input::read(BufReader::new(File::open(path)?), |f| {
                rows += f.rows.len();
                events(&mut observer, &f, true);
                peak = peak.max(observer.tracked());
            })?;
            eprintln!("rows={rows} peak={peak} refused={}", observer.refused);
            if observer.refused > 0 {
                return Err("capacity exceeded".into());
            }
        }
        [cmd, path, times] if cmd == "bench" => {
            let times: u64 = times.parse()?;
            let mut frames = Vec::new();
            input::read(BufReader::new(File::open(path)?), |f| frames.push(f))?;
            let rows: usize = frames.iter().map(|f| f.rows.len()).sum();
            let run = || {
                let mut o = Observer::default();
                frames.iter().map(|f| events(&mut o, f, false)).sum::<u64>()
            };
            let one = std::hint::black_box(run());
            let start = Instant::now();
            let begin = cpu()?;
            let mut sum = 0;
            for _ in 0..times {
                sum += std::hint::black_box(run());
            }
            let spend = cpu()? - begin;
            let wall = start.elapsed().as_nanos();
            assert_eq!(sum, one * times);
            println!("{rows} {times} {spend} {wall} {one}");
        }
        _ => return Err(
            "usage: keenflow device frames|shadow|samples|tuple-samples FILE [CLIENT:PEER_IDS] | pcap RAW.pcap seconds.log fast.frames [STEP_MS] | classify FILE | shadow LOG | samples LOG | tuple-samples LOG | observe FILE | bench FILE N"
                .into(),
        ),
    }
    Ok(())
}
