"""Compare shipped editions without evaluating shell code or sending packets."""
import re
import runpy
from pathlib import Path

BUILD = Path(__file__).resolve().parent
SHARE = BUILD.parent / "packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-strategies"
tools = runpy.run_path(str(BUILD / "check-nfqws-assets.py"))
parse = tools["parse_shell_assignments"]
ports = tools["expand_ports"]


def plan(text):
    """Preserve ordering, bindings, cutoffs and selectors. Never drop unknown arguments."""
    cfg = parse(text)

    def expand(key, stack=()):
        if key in stack:
            raise ValueError(f"Recursive config reference: {key}")
        value = cfg.get(key, "")
        return re.sub(r"\$(?:\{(\w+)\}|(\w+))", lambda m:
                      expand(m[1] or m[2], (*stack, key))
                      if (m[1] or m[2]) in cfg else m[0], value)

    result = {}
    for key in cfg:
        if key.startswith("MODE_") or key in ("LOG_LEVEL", "LOG_DEBUG_PATH", "CONFIG_VERSION"):
            continue
        if key in ("TCP_PORTS", "UDP_PORTS"):
            result[key] = tuple(sorted(ports(cfg[key], ":-")))
            continue
        words = expand(key).split()
        if key.startswith("NFQWS_") and "ARGS" in key:
            # Empty profile and disabled profile do not select traffic.
            profiles = [[]]
            for w in words:
                if w == "--new" or w.startswith("--new="):
                    profiles.append([])
                    if w == "--new":
                        continue
                profiles[-1].append(w)
            result[key] = tuple(tuple(p) for p in profiles if p and "--skip" not in p)
        else:
            result[key] = tuple(words)
    return result


def changes(old, new):
    """Distinguish a changed match or action chain from a renamed profile.

    Keep profile order. Unknown switches are retained, never silently
    classified as a harmless name change. This is not a WAN measurement.
    """
    def project(profiles, selectors):
        match = ("--filter-", "--hostlist", "--ipset", "--ssid", "--payload=")
        return tuple(tuple(arg for arg in profile if not arg.startswith("--new=")
                           and arg.startswith(match) == selectors)
                     for profile in profiles)

    for name in sorted(old.keys() | new.keys()):
        a, b = old.get(name, ()), new.get(name, ())
        if a == b:
            continue
        if not (name.startswith("NFQWS_") and "ARGS" in name):
            yield name
            continue
        kinds = []
        if project(a, True) != project(b, True):
            kinds.append("selectors/order")
        if project(a, False) != project(b, False):
            kinds.append("arguments/order")
        yield name + ":" + ("+".join(kinds) or "profile-name")


def compare():
    files = {f.parent.name: f.read_text(encoding="utf-8")
             for f in SHARE.glob("*/nfqws2.conf")}
    for label, text in sorted(files.items()):
        if not label.startswith("1.5.2 "):
            continue
        name = text.splitlines()[0].split("rollback: ")[1].strip()
        old, new = plan(files[name]), plan(text)
        delta = list(changes(old, new))
        yield label, name, delta


if __name__ == "__main__":
    for label, source, delta in compare():
        print(f"{label} vs {source}: {', '.join(delta) or 'same effective options'}")
