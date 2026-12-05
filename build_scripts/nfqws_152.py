"""Derive opt-in profiles. Never rewrite the originals (also the rollback set)."""
import hashlib
import re
from pathlib import Path

LISTS = "/opt/etc/nfqws2/lists/"
IP_EX = "--ipset-exclude=" + LISTS + "ipset_exclude.list"
HOST_EX = "--hostlist-exclude=" + LISTS + "exclude.list"
REPORTER = "--lua-init=@/opt/var/lib/keen-pbr/nfqws-rotator-telemetry-v1.lua"
CIRC = "--lua-desync=circular:"
FRAG = ["send:ipfrag:ipfrag_pos_udp=88:dir=out", "drop:dir=out"]


def args(text):
    return re.sub(r"(?m)^\s*#.*$", "", text).split()


def split_pool(tokens):
    i, = [i for i, x in enumerate(tokens) if x.startswith(CIRC)]
    return tokens[:i], tokens[i], tokens[i + 1:]


def tcp(tokens):
    before, detector, actions = split_pool(tokens)
    i = actions.index("--payload=http_req")
    http, actions = actions[i:], actions[:i]
    if actions[-1:] == ["--out-range=a"]:
        actions.pop()
    # Only move independent HTTP handlers. Keep the precise SYN and late
    # retransmission windows of the managed TCP profiles.
    j = next(i for i, x in enumerate(before) if x.startswith(("--payload=", "--out-range=", "--lua-desync=")))
    filters, settings = before[:j], before[j:]
    if "--in-range=x" not in actions:
        detector += ":key=tcp_general"
        # A connection-wide window action has no strategy number. Keep it
        # outside the part of the plan owned by circular.
        window = [x for x in settings if x.startswith("--lua-desync=wssize:")]
        filters += window
        actions = ["--in-range=x", *(x for x in settings if x not in window), *actions]
        settings = ["--payload=all", "--in-range=-s5556"]
    return filters + http + settings + [detector] + [
        x.replace(":midhost=host-2", "") + (
            ":tcp_seq=10000" if x.startswith("--lua-desync=fake:") and ":tcp_ts=" in x
            and ":tcp_seq=" not in x and ":tcp_ack=" not in x else "") for x in actions]


def udp(tokens, key, fragment=False):
    before, _, actions = split_pool(tokens)
    filters = [x for x in before if x.startswith("--filter-")]
    if "--in-range=x" in actions:
        actions = actions[actions.index("--in-range=x") + 1:]
    elif key == "quic_general":
        actions = ["--payload=quic_initial", *actions]
    else:
        actions = [x for x in before if x.startswith(("--out-range=", "--payload="))] + actions
    if key == "quic_general":
        filters = ["--filter-udp=443", "--filter-l7=quic,discord,stun,wireguard,dht",
                   "--payload=discord_ip_discovery,stun,wireguard_initiation,dht",
                   "--lua-desync=fake:blob=0x00000000:repeats=6"]
    else:
        filters = [x + ",dht" if x.startswith("--filter-l7=") else x for x in filters]
        actions = [x + ",dht" if x.startswith("--payload=wireguard") else x for x in actions]
    if fragment:
        slot = 1 + max(map(int, re.findall(r":strategy=(\d+)", " ".join(actions))))
        actions += [f"--lua-desync={a}:strategy={slot}" for a in FRAG]
    # QUIC receives the mode or IPSET suffix at launch. Registering the
    # same exclusion twice in one profile is a fatal engine error.
    excludes = [] if key == "quic_general" else [IP_EX]
    return [*filters, *excludes, "--payload=all", "--in-range=-n2",
            CIRC + "fails=2:time=300:udp_in=1:udp_out=4:key=" + key + ":hostkey=host_ip",
            "--in-range=x", *actions]


def youtube(actions, domains):
    match = ["--filter-udp=443", "--filter-l7=quic", "--hostlist-domains=" + domains,
             HOST_EX, IP_EX, "--payload=all", "--in-range=-n2"]
    detector = (CIRC + "fails=2:time=300:key=yt_quic:hostkey=host_ip"
                ":success_detector=keen_pbr_video_progress:failure_detector=keen_pbr_video_retry")
    revision = hashlib.sha256("\0".join([*match, detector, *actions]).encode()).hexdigest()[:16]
    return [*match, detector + ":kpbr_rev=" + revision, *actions]


def custom(tokens, quic, domains, dedicated):
    blocks = []
    for x in tokens:
        if not blocks or x.startswith("--new"):
            blocks.append([])
        blocks[-1].append(x)
    for b in blocks:
        if b[0] == "--new=webrtc_passthrough":
            # This is an exact no-action guard. Excluding addresses here
            # would let their STUN packets fall through to later actions.
            continue
        if b[0] == "--new=yt_quic":
            b[1:] = youtube(split_pool(b)[2], domains)
            dedicated = False
        elif b[0] == "--new=discord_udp":
            before, detector, actions = split_pool(b)
            i = before.index("--out-range=<n2")
            b[:] = [*before[:i], "--payload=all", "--in-range=-n2", detector,
                    "--in-range=x", *before[i:], *actions]
        if IP_EX not in b and any(x.startswith(("--filter-tcp=", "--filter-udp=")) for x in b):
            b.insert(int(b[0].startswith("--new")), IP_EX)
    if dedicated:
        blocks.append(["--new=yt_quic", *youtube(split_pool(quic)[2], domains)])
    return sum(blocks, [])


def modernize(text, name, wrap, domains):
    def field(key):
        return args(re.search('(?m)^' + key + '="([^"]*)"$', text)[1])

    base = field("NFQWS_BASE_ARGS")
    if REPORTER not in base:
        base.insert(0, "--writable=/var/run/keen-pbr-nfqws")
        base.append(REPORTER)
    quic = udp(field("NFQWS_ARGS_QUIC"), "quic_general",
               name not in ("01 safe", "ver3 safe"))
    updates = {
        "NFQWS_BASE_ARGS": base,
        "NFQWS_ARGS": tcp(field("NFQWS_ARGS")),
        "NFQWS_ARGS_QUIC": quic,
        "NFQWS_ARGS_UDP": udp(field("NFQWS_ARGS_UDP"), "udp_general"),
        "NFQWS_ARGS_CUSTOM": custom(field("NFQWS_ARGS_CUSTOM"), quic, domains,
                                    name.startswith(("ver8 ", "ver9 ", "ver10 "))),
        "MODE_LIST": ["--hostlist=" + LISTS + "user.list", HOST_EX, IP_EX],
        "MODE_ALL": [HOST_EX, IP_EX],
        "MODE_AUTO": ["$MODE_LIST", "--hostlist-auto=" + LISTS + "auto.list",
                      "--hostlist-auto-debug=/opt/var/log/nfqws2.log"],
        "NFQWS_ARGS_IPSET": ["--ipset=" + LISTS + "ipset.list", IP_EX, HOST_EX],
    }
    # Older derivatives only select their TCP profile after L7 detection.
    # Give the scoped lab a chance to see SYN, without shadowing an existing
    # unknown/SYN profile (Max) or touching the rollback set.
    if not any(x.startswith("--filter-l7=") and "unknown" in x.split("=")[1].split(",")
               for x in updates["NFQWS_ARGS"]):
        updates["NFQWS_ARGS_CUSTOM"] += [
            "--new=cdn_trial_syn", "--filter-l3=ipv4", "--filter-tcp=443",
            "--filter-l7=unknown", IP_EX, "--payload=empty", "--out-range=-n3",
            "--lua-desync=keen_pbr_cdn_syn",
        ]
    for key, values in updates.items():
        values = [x + ":kpbr_watch=1" if x.startswith(CIRC) else x for x in values]
        text, count = re.subn('(?m)^' + key + '="[^"]*"$', lambda _: wrap(key, values), text)
        if count != 1:
            raise ValueError((name, key))
    # Legacy comments describe different actions and thresholds.
    text = re.sub(r"(?m)^#.*\n", "", text)
    text = re.sub(r"(?m)^IPV6_ENABLED=1$", "IPV6_ENABLED=0", text)
    return "# keen-pbr / nfqws2 1.5.2; rollback: " + name + "\n" + text


def render(source, target, names, wrap, domains):
    for name in names:
        src = Path(source) / name
        dst = Path(target) / ("1.5.2 " + name.replace("aggresive", "aggressive"))
        dst.mkdir(exist_ok=True, parents=True)
        config = modernize((src / "nfqws2.conf").read_text(encoding="utf-8"), name, wrap, domains)
        (dst / "nfqws2.conf").write_bytes(config.encode())
        manifest = src / "required-blobs.txt"
        if manifest.exists():
            (dst / manifest.name).write_bytes(manifest.read_bytes())
