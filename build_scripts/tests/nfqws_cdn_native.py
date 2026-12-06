"""Run only inside a disposable --network none container with NET_ADMIN.
Use TEST-NET loopback addresses, an offline ClientHello and a real nfqws2.
No router or external DNS, no persistent firewall or config.
"""
import contextlib
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

phone, tv, server = "10.77.0.44", "10.77.0.152", "198.51.100.12"
root = Path(__file__).resolve().parents[2]
reporter = root / "packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-lua/rotator-telemetry.lua"
up = Path(sys.argv[1])
binary = up / "binaries/linux-x86_64/nfqws2"
mail = Path("/var/run/keen-pbr-cdn-control")


def run(*args):
    subprocess.run(args, check=True)


def wait(fn, timeout=8):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        value = fn()
        if value:
            return value
        time.sleep(.05)
    raise AssertionError("timeout: " + str(fn))


def hello():
    out = ssl.MemoryBIO()
    obj = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), out,
        server_hostname="r1.googlevideo.com")
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def connect(client):
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x800)) as capture:
        capture.bind(("lo", 0))
        capture.settimeout(2)
        with socket.socket() as s:
            s.settimeout(3)
            s.bind((client, 0))
            s.connect((server, 443))
            with listener.accept()[0] as peer:
                peer.settimeout(3)
                data = hello()
                s.sendall(data)
                got = b""
                while len(got) < len(data):
                    piece = peer.recv(4096)
                    if not piece:
                        break
                    got += piece
                assert got == data
            while True:
                raw = capture.recv(65535)[14:]
                tcp = raw[(raw[0] & 15)*4:]
                if raw[9] == 6 and raw[12:16] == socket.inet_aton(client) and tcp[13] == 2:
                    return struct.unpack_from("!H", tcp, 14)[0]


if os.environ.get("KPBR_DISPOSABLE_NETNS") != "1" or os.listdir("/sys/class/net") != ["lo"]:
    raise SystemExit("requires an explicitly disposable loopback-only network namespace")
if mail.exists():
    raise SystemExit("not an empty trial environment")
for address in (phone, tv, server):
    run("ip", "address", "add", address + "/32", "dev", "lo")
run("iptables", "-t", "mangle", "-A", "OUTPUT", "-o", "lo", "-p", "tcp",
    "--dport", "443", "-d", server, "-m", "mark", "--mark", "0",
    "-j", "NFQUEUE", "--queue-num", "778", "--queue-bypass")

accounting = os.environ.get("KPBR_TEST_CONNTRACK") == "1"
if accounting:
    assert os.environ.get("KPBR_CDN_BRIDGE") and os.environ.get("KPBR_QUIC_HEX")
    assert Path("/proc/sys/net/netfilter/nf_conntrack_acct").read_text().strip() == "1"
    # Use the production sampler's paths only inside this disposable container.
    state = Path("/var/run/keen-pbr-nfqws")
    state.mkdir(mode=0o700)
    workspace = contextlib.nullcontext(str(state))
else:
    workspace = tempfile.TemporaryDirectory()
with workspace as tmp, socket.socket() as listener:
    directory = Path(tmp)
    os.chown(tmp, 65534, 65534)
    installed = directory/"reporter.lua"
    shutil.copyfile(reporter,installed)
    installed.chmod(0o644)
    listener.bind((server, 443))
    listener.listen()
    args = [str(binary), "--qnum=778", "--uid=65534:65534", "--debug=1",
            "--writable="+tmp, "--ipcache-hostname"]
    args += ["--lua-init=@"+str(p) for p in (
        up/"lua/zapret-lib.lua", up/"lua/zapret-antidpi.lua", up/"lua/zapret-auto.lua", installed)]
    for pool, l7 in (("gv_tcp","tls"), ("tcp_general","unknown")):
        if pool == "tcp_general":
            args.append("--new")
        args += ["--filter-tcp=443", "--filter-l7="+l7]
        if pool == "gv_tcp":
            args.append("--hostlist-domains=googlevideo.com")
        args += ["--payload=all", "--lua-desync=circular:key="+pool+":kpbr_watch=1:hostkey=host_ip",
                 "--payload=tls_client_hello", "--lua-desync=multisplit:pos=1:strategy=1"]
    pool = "gv_tcp"
    if len(sys.argv)>2:
        share = reporter.parents[1]
        profile = share/"nfqws-strategies"/sys.argv[2]/"nfqws2.conf"
        fields = dict(re.findall(r'(?m)^([A-Z0-9_]+)="([^"]*)"',profile.read_text()))
        pool = "gv_tcp" if ":key=gv_tcp:" in fields["NFQWS_ARGS_CUSTOM"] else "tcp_general"
        args = args[:4]
        for field in ("NFQWS_BASE_ARGS","NFQWS_ARGS_CUSTOM","--new","NFQWS_ARGS","MODE_LIST"):
            for word in fields.get(field,field).split():
                if word.startswith("--writable="):
                    word="--writable="+tmp
                word=word.replace("/opt/etc/nfqws2/lua/",str(up/"lua")+"/")
                word=word.replace("/opt/var/lib/keen-pbr/nfqws-rotator-telemetry-v1.lua",str(installed))
                if "/opt/etc/nfqws2/blobs/" in word:
                    folder = Path(sys.argv[3]) if Path(word).name in ("quic_initial.bin","tls_clienthello.bin") else share/"nfqws-blobs"
                    word=word.replace("/opt/etc/nfqws2/blobs/",str(folder)+"/")
                if "/opt/etc/nfqws2/lists/" in word:
                    name=Path(word).name
                    (directory/name).write_text("googlevideo.com\n" if name=="user.list" else "")
                    word=word.split("=")[0]+"="+str(directory/name)
                args.append(word)
    report = directory/"cdn-v1"
    def snapshot():
        return report.read_text() if report.exists() else ""
    def command(op):
        bridge = os.environ.get("KPBR_CDN_BRIDGE")
        if bridge:
            action, *fields = op.split()
            request = {"op": action}
            if action == "start":
                request.update(zip(("client", "server", "protocol", "pool", "mode"), fields))
            else:
                request.update(session=int(fields[0]), round=int(fields[1]))
            seq = int(subprocess.check_output(
                [bridge, str(proc.pid), tmp, json.dumps(request), str(mail)]))
        else:
            seq = int(time.clock_gettime(time.CLOCK_BOOTTIME)*1000)
            mail.write_text(f"{generation} {seq} {op}\n")
        wait(lambda: snapshot().split()[2] == str(seq))
        return seq
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen(args, stdout=log, stderr=log)
        try:
            wait(lambda: proc.poll() is not None or b"SO_RCVBUF=4096" in os.pread(log.fileno(), 1000000, 0))
            time.sleep(.2)
            assert proc.poll() is None
            assert connect(phone) != 1
            endpoint = f"{phone} {server} tcp {pool}"
            wait(lambda: endpoint in snapshot())
            generation = snapshot().split()[0]
            session = command("start "+endpoint+" window")
            command(f"play {session} 1")
            assert connect(tv) != 1
            assert connect(phone) == 1
            wait(lambda: "E "+endpoint+" 0 " in snapshot())
            if os.environ.get("KPBR_WAIT_EXPIRY") == "1":
                # Leave the mailbox and process alone for the real lease.
                # Start a second attempt so that the candidate is still
                # armed near the deadline, independent of round timeouts.
                deadline = session / 1000 + 300
                time.sleep(max(0, deadline - time.clock_gettime(time.CLOCK_BOOTTIME) - 15))
                trial = next(line.split() for line in snapshot().splitlines() if line.startswith("T "))
                command(f"play {session} {trial[6]}")
                assert connect(phone) == 1
                wait(lambda: "expired 0" in snapshot(), 25)
            else:
                command(f"stop {session} 1")
            assert connect(phone) != 1
            print(sys.argv[2:], "native NFQUEUE: intact ClientHello, scoped SYN window, normal TV,",
                  "300 s expiry" if os.environ.get("KPBR_WAIT_EXPIRY") == "1" else "manual rollback")
            if os.environ.get("KPBR_QUIC_HEX"):
                # Feed a genuine, encrypted v1 Initial to the packaged QUIC
                # profile, not the mocks used by the counter replay test.
                packet = bytes.fromhex(os.environ["KPBR_QUIC_HEX"])
                limit = ("-m", "connbytes", "--connbytes", "1:15", "--connbytes-dir",
                         "original", "--connbytes-mode", "packets") if accounting else ()
                run("iptables", "-t", "mangle", "-A", "OUTPUT", "-o", "lo", "-p", "udp",
                    "--dport", "443", "-d", server, "-m", "mark", "--mark", "0", *limit,
                    "-j", "NFQUEUE", "--queue-num", "778", "--queue-bypass")
                def initial(client):
                    with socket.socket(type=socket.SOCK_DGRAM) as sender:
                        sender.bind((client, 0))
                        sender.sendto(packet, (server, 443))
                with socket.socket(type=socket.SOCK_DGRAM) as receiver:
                    receiver.bind((server,443))
                    key = f"{phone} {server} udp yt_quic"
                    initial(phone)
                    wait(lambda: "E "+key+" 1 " in snapshot())
                    session = command("start "+key+" auto")
                    command(f"play {session} 1")
                    initial(phone)
                    wait(lambda: "observed" in snapshot())
                    command(f"stall {session} 1")
                    command(f"play {session} 2")
                    initial(phone)
                    initial(tv)
                    wait(lambda: "E "+key+" 2 " in snapshot() and
                         f"E {tv} {server} udp yt_quic 1 " in snapshot())
                    command(f"stop {session} 2")
                    initial(phone)
                    wait(lambda: "E "+key+" 1 " in snapshot())
                    print("native QUIC Initial: observed, isolated variant, rollback")
                    if accounting:
                        def trial():
                            return next(row.split() for row in snapshot().splitlines()
                                        if row.startswith("T "))

                        def sample_until(condition, timeout=9):
                            end = time.monotonic() + timeout
                            while time.monotonic() < end:
                                run(os.environ["KPBR_CDN_BRIDGE"], "--sample")
                                if condition(trial()):
                                    return
                                time.sleep(.35)
                            for path in (directory / "video-watch", Path("/var/run/keen-pbr-video")):
                                if path.exists():
                                    print(path.name, path.read_text())
                            raise AssertionError(("conntrack timeout", trial()))

                        def playback(round_id, slow=False):
                            command(f"play {session} {round_id}")
                            with socket.socket(type=socket.SOCK_DGRAM) as sender:
                                sender.bind((phone, 0))
                                sender.sendto(packet, (server, 443))
                                wait(lambda: trial()[15] == "observed")
                                # All significant reply data follows the queue cutoff.
                                for _ in range(20):
                                    sender.sendto(b"x", (server, 443))
                                receiver.sendto(bytes(9874), sender.getsockname())
                                sample_until(lambda t: int(t[12]) >= 9874)
                                assert trial()[13] == "0" and trial()[16] == "0"
                                if slow:
                                    until = time.monotonic() + 4
                                    sample_until(lambda _: time.monotonic() >= until)
                                command(f"frame {session} {round_id}")
                                for checkpoint in ("1", "2"):
                                    for _ in range(32):
                                        receiver.sendto(bytes(1200), sender.getsockname())
                                    sample_until(lambda t: t[13] == checkpoint)
                                sample_until(lambda t: t[16] == "1", 15)
                                command(f"stable {session} {round_id}")

                        session = command("start "+key+" auto")
                        ranking = os.environ.get("KPBR_TEST_RANKING") == "1"
                        playback(1, slow=ranking)
                        wait(lambda: "R 1 1 0 0 " in snapshot())
                        if ranking:
                            # Simulate two slower confirmed starts on slot 1 and
                            # two faster ones on slot 2. The encrypted traffic
                            # alone must never stand in for the user's marks.
                            playback(2, slow=True)
                            assert trial()[8] == "2"
                            playback(3)
                            playback(4)
                            for _ in range(64):
                                if trial()[9] == "winner":
                                    break
                                turn = trial()[6]
                                command(f"play {session} {turn}")
                                command(f"stall {session} {turn}")  # no matching stream
                            assert trial()[8:10] == ["2", "winner"] and trial()[14] == "2"
                            initial(phone)
                            wait(lambda: "E "+key+" 2 " in snapshot())
                            print("confirmed twice per candidate: faster slot 2 selected")
                        command(f"stop {session} {trial()[6]}")
                        print("kernel conntrack beyond packet 15: small reply rejected, "
                              "two growth steps, frame and stability credited")

                        def endpoint_row():
                            return next(row.split() for row in snapshot().splitlines()
                                        if row.startswith("E "+key+" "))

                        def sampled(sender):
                            try:
                                fields = (directory / "video-watch").read_text().splitlines()[1:]
                                counters = Path("/var/run/keen-pbr-video").read_text().splitlines()[1:]
                            except FileNotFoundError:
                                return False
                            port = str(sender.getsockname()[1])
                            ids = {row[0] for row in map(str.split, fields)
                                   if row[1:] == [phone, port, server]}
                            return any(row.split()[0] in ids for row in counters)

                        # Outside a trial, two independent small replies with
                        # continuing demand flag this endpoint. Growth on a
                        # later ordinary connection must remove the flag.
                        for attempt in (1, 2, 3):
                            with socket.socket(type=socket.SOCK_DGRAM) as sender:
                                sender.bind((phone, 0))
                                sender.sendto(packet, (server, 443))
                                # A response racing the queued Initial can
                                # create a reverse conntrack entry on loopback.
                                sample_until(lambda _: sampled(sender))
                                receiver.sendto(bytes(9874), sender.getsockname())
                                time.sleep(1.2)
                                if attempt < 3:
                                    for _ in range(6):
                                        sender.sendto(b"x", (server, 443))
                                    sample_until(lambda _: endpoint_row()[9:11] ==
                                                 ["small_replies", str(attempt)], 20)
                                    ttl = int(endpoint_row()[11])
                                    assert (ttl == 0 if attempt == 1 else 880 <= ttl <= 900)
                                else:
                                    def burst(_):
                                        for _ in range(32):
                                            receiver.sendto(bytes(1200), sender.getsockname())
                                        return endpoint_row()[9:12] == ["growth", "0", "0"]
                                    sample_until(burst)
                        print("passive kernel replay: first suspect, second flagged for 15 min, "
                              "healthy connection cleared flag")

                        # Reproduce the startup plateau after the queue cutoff.
                        # Only outbound packets enter NFQUEUE here. The next
                        # Initial must see the selected slot, not just a UI flag.
                        with contextlib.ExitStack() as stack:
                            def fresh():
                                s = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                                s.bind((phone, 0))
                                s.sendto(packet, (server, 443))
                                sample_until(lambda _: sampled(s))
                                return s

                            sender = fresh()
                            original = int(endpoint_row()[5])
                            count = int(endpoint_row()[6])
                            assert count > 1
                            for attempt in (1, 2):
                                for _ in range(20):
                                    sender.sendto(b"x", (server, 443))
                                for _ in range(66):
                                    receiver.sendto(bytes(1200), sender.getsockname())
                                sample_until(lambda _: int(endpoint_row()[7]) >= 79000)
                                end = time.monotonic() + 6

                                def trickle(_):
                                    receiver.sendto(bytes(80), sender.getsockname())
                                    return time.monotonic() >= end

                                sample_until(trickle)
                                assert endpoint_row()[10] == str(attempt - 1)
                                sender = fresh()
                                expected = original if attempt == 1 else original % count + 1
                                sample_until(lambda _: endpoint_row()[10] == str(attempt)
                                             and int(endpoint_row()[5]) == expected)
                            print("kernel QUIC: 80 KiB plateau beyond packet 15, first retry "
                                  "counted once, second retry used the next slot")
        except Exception:
            log.seek(0)
            lines = log.read().decode(errors="replace").splitlines()
            print(*lines[-6:], sep="\n")
            print(*[s[:250] for s in lines if "error" in s.lower() or "failed" in s.lower()][-8:],sep="\n")
            print(snapshot(), *[s[:250] for s in lines if any(x in s.lower() for x in
                  ("error", "failed", "circular", "denied", "lua", "profile"))][-42:], sep="\n")
            raise
        finally:
            proc.terminate()
            proc.wait(timeout=5)
