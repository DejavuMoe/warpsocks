#!/usr/bin/env python3
"""check_policy.py - executable repository policy (stdlib only).

Turns prose invariants (README, SECURITY.md, compose.yaml, Dockerfile,
.env.example, .dockerignore, CI workflows) into checks that fail the build.

    python3 tools/check_policy.py                 run every check
    python3 tools/check_policy.py --check pins    run one (dockerignore|pins|compose)
    python3 tools/check_policy.py --self-test     prove each check rejects violations
    python3 tools/check_policy.py --root DIR      check another tree (default: repo root)

Exit status: 0 = all checks pass, 1 = a policy violation, 2 = usage / unreadable file.

The compose/.env/.dockerignore parsers are deliberately tiny: they understand
exactly the shapes this repository uses, and reject anything they cannot parse
instead of guessing (fail closed).
"""

import argparse
import glob
import os
import re
import sys

ALLOWED_DOCKERIGNORE = {"!Makefile", "!include/", "!src/"}
REQUIRED_CAP_ADD = {"NET_ADMIN", "CHOWN", "SETUID", "SETGID", "KILL"}
MAX_UDP_PORTS = 1024  # UDP_PORT_COUNT's upper bound in src/config.c
SHA40 = re.compile(r"[0-9a-f]{40}")
LOOPBACK = "127.0.0.1"


class Policy(Exception):
    """Raised for input the checks cannot interpret."""


# ------------------------------------------------------------------ helpers


def strip_comment(line):
    """Drops a trailing '# ...' comment (a '#' at line start or after whitespace, outside quotes)."""
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i]
    return line


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def yaml_lists(text, key):
    """Every block list under a mapping key `key:` -> list of lists of scalar strings."""
    lines = [strip_comment(l).rstrip() for l in text.splitlines()]
    found = []
    for i, line in enumerate(lines):
        if re.fullmatch(r"\s*" + re.escape(key) + r":\s*", line):
            base = indent_of(line)
            items = []
            for nxt in lines[i + 1 :]:
                if not nxt.strip():
                    continue
                m = re.fullmatch(r"(\s*)-\s+(.*)", nxt)
                if not m or len(m.group(1)) < base:
                    break
                items.append(m.group(2).strip().strip("\"'"))
            found.append(items)
    return found


def split_top(expr, sep):
    """Splits on `sep` outside ${...}."""
    parts, depth, cur, i = [], 0, "", 0
    while i < len(expr):
        if expr.startswith("${", i):
            depth += 1
            cur += "${"
            i += 2
            continue
        ch = expr[i]
        if ch == "}" and depth:
            depth -= 1
        if ch == sep and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
        i += 1
    parts.append(cur)
    return parts


def var_default(expr):
    """'${NAME:-dflt}' / '${NAME-dflt}' -> ('NAME', 'dflt'); '${NAME}' -> ('NAME', None); literal -> (None, literal)."""
    m = re.fullmatch(r"\$\{(\w+)(?::?-([^}]*))?\}", expr)
    if m:
        return m.group(1), m.group(2)
    if "$" in expr:
        raise Policy("unsupported expression %r" % expr)
    return None, expr


def parse_env(text):
    env = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"([A-Za-z_]\w*)=(.*)", line)
        if not m:
            raise Policy(".env.example: cannot parse line %r" % raw)
        env[m.group(1)] = m.group(2).strip()
    return env


def as_port(value, what):
    if not re.fullmatch(r"[0-9]+", value or ""):
        raise Policy("%s: %r is not a number" % (what, value))
    return int(value)


# ------------------------------------------------------------------- checks
# Each check takes the file texts it needs and returns a list of violation strings.


def check_dockerignore(text):
    errs = []
    entries = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
    if not entries or entries[0] != "*":
        errs.append(".dockerignore: first rule must be '*' (deny everything), got %r" % (entries[:1] or "nothing"))
    allow = [e for e in entries if e.startswith("!")]
    extra = sorted(set(allow) - ALLOWED_DOCKERIGNORE)
    missing = sorted(ALLOWED_DOCKERIGNORE - set(allow))
    if extra:
        errs.append(".dockerignore: unexpected allowlist entries %s (build context bloat)" % extra)
    if missing:
        errs.append(".dockerignore: missing allowlist entries %s" % missing)
    if len(allow) != len(set(allow)):
        errs.append(".dockerignore: duplicate allowlist entries")
    other = [e for e in entries[1:] if not e.startswith("!")]
    if other:
        errs.append(".dockerignore: only '*' and the '!' allowlist are allowed, found %s" % other)
    return errs


def check_pins(dockerfile, workflows):
    """workflows: {path: text}"""
    errs = []
    args = re.findall(r"^ARG\s+HEV_COMMIT=(\S*)\s*$", dockerfile, re.M)
    if len(args) != 1:
        errs.append("Dockerfile: expected exactly one 'ARG HEV_COMMIT=<sha>' line, found %d" % len(args))
    elif not SHA40.fullmatch(args[0]):
        errs.append("Dockerfile: HEV_COMMIT must be a full 40-hex-char lowercase commit, got %r" % args[0])
    if not workflows:
        errs.append(".github/workflows: no workflow files found")
    for path, text in sorted(workflows.items()):
        for n, raw in enumerate(text.splitlines(), 1):
            m = re.match(r"^\s*(?:-\s+)?uses:\s*(\S+)", strip_comment(raw))
            if not m:
                continue
            ref = m.group(1).strip("\"'")
            if ref.startswith("./"):
                continue  # local action
            if "@" not in ref:
                errs.append("%s:%d: 'uses: %s' has no @<sha> pin" % (path, n, ref))
            elif not SHA40.fullmatch(ref.rsplit("@", 1)[1]):
                errs.append("%s:%d: 'uses: %s' is not pinned to a 40-char commit SHA" % (path, n, ref))
    return errs


def check_compose(compose, env_example):
    errs = []

    drops = yaml_lists(compose, "cap_drop")
    if not drops:
        errs.append("compose.yaml: no cap_drop")
    for items in drops:
        if "ALL" not in items:
            errs.append("compose.yaml: cap_drop must contain ALL, got %s" % items)

    adds = yaml_lists(compose, "cap_add")
    if not adds:
        errs.append("compose.yaml: no cap_add")
    for items in adds:
        if set(items) != REQUIRED_CAP_ADD or len(items) != len(set(items)):
            errs.append(
                "compose.yaml: cap_add must be exactly %s, got %s" % (sorted(REQUIRED_CAP_ADD), items)
            )

    secopts = yaml_lists(compose, "security_opt")
    if not secopts:
        errs.append("compose.yaml: no security_opt")
    for items in secopts:
        if "no-new-privileges:true" not in items:
            errs.append("compose.yaml: security_opt must contain no-new-privileges:true, got %s" % items)

    port_lists = yaml_lists(compose, "ports")
    if not port_lists:
        errs.append("compose.yaml: no ports")
    for items in port_lists:
        errs += _check_ports(items)

    errs += _check_env(env_example)
    errs += _check_compose_defaults(compose)
    return errs


def _check_ports(items):
    errs, by_proto = [], {}
    for item in items:
        try:
            spec, _, proto = item.partition("/")
            proto = proto or "tcp"
            parts = split_top(spec, ":")
            if len(parts) != 3:
                errs.append("compose.yaml: port %r must be '<bind-ip>:<host>:<container>/<proto>'" % item)
                continue
            ip, host, cont = parts
            _, dflt = var_default(ip)
            if dflt != LOOPBACK:
                errs.append("compose.yaml: port %r: default bind IP must be %s, got %r" % (item, LOOPBACK, dflt))
            if host != cont:
                errs.append("compose.yaml: port %r: host and container ports differ (%s vs %s)" % (item, host, cont))
            if proto in by_proto:
                errs.append("compose.yaml: duplicate %s port mapping" % proto)
            by_proto[proto] = (ip, host)
        except Policy as e:
            errs.append("compose.yaml: port %r: %s" % (item, e))
    for proto in ("tcp", "udp"):
        if proto not in by_proto:
            errs.append("compose.yaml: missing %s port mapping" % proto)
    if "tcp" in by_proto and "udp" in by_proto:
        if by_proto["tcp"][0] != by_proto["udp"][0]:
            errs.append("compose.yaml: tcp and udp bind-IP expressions differ")
        rng = split_top(by_proto["udp"][1], "-")
        if len(rng) != 2:
            errs.append("compose.yaml: udp port must be a range <first>-<last>, got %r" % by_proto["udp"][1])
        elif rng[0] != by_proto["tcp"][1]:
            errs.append("compose.yaml: udp range must start at the tcp port (%s), got %s" % (by_proto["tcp"][1], rng[0]))
    return errs


def _udp_range_errs(where, port, last, count):
    """The relay range SOCKS_PORT..UDP_PORT_LAST, and UDP_PORT_COUNT when it is given."""
    errs = []
    if not port <= last <= 65535 or last - port + 1 > MAX_UDP_PORTS:
        errs.append(
            "%s: UDP_PORT_LAST (%d) must be in SOCKS_PORT..SOCKS_PORT + %d (%d..%d)"
            % (where, last, MAX_UDP_PORTS - 1, port, min(port + MAX_UDP_PORTS - 1, 65535))
        )
    if count is not None and last != port + count - 1:
        errs.append(
            "%s: UDP_PORT_LAST (%d) != SOCKS_PORT + UDP_PORT_COUNT - 1 (%d)" % (where, last, port + count - 1)
        )
    return errs


def _check_compose_defaults(compose):
    """
    The ${VAR:-default} values in compose.yaml describe one valid relay range,
    and the container learns UDP_PORT_LAST, so it can derive UDP_PORT_COUNT
    from the range that is actually published (a numeric UDP_PORT_COUNT
    default would silently disagree once UDP_PORT_LAST is changed).
    """
    d = {}
    for name in ("SOCKS_PORT", "UDP_PORT_LAST"):
        values = set(re.findall(r"\$\{" + name + r":?-([0-9]+)\}", compose))
        if not values:
            return ["compose.yaml: no numeric default for ${%s:-...}" % name]
        if len(values) != 1:
            return ["compose.yaml: the defaults of ${%s:-...} disagree: %s" % (name, sorted(values))]
        d[name] = int(values.pop())
    errs = _udp_range_errs("compose.yaml defaults", d["SOCKS_PORT"], d["UDP_PORT_LAST"], None)
    if not re.search(r"^\s+UDP_PORT_LAST:\s*\$\{UDP_PORT_LAST:?-[0-9]+\}\s*$", compose, re.M):
        errs.append("compose.yaml: environment must pass UDP_PORT_LAST: ${UDP_PORT_LAST:-...} to the container")
    if re.search(r"\$\{UDP_PORT_COUNT:?-[0-9]+\}", compose):
        errs.append("compose.yaml: UDP_PORT_COUNT must not have a numeric default; it is derived from UDP_PORT_LAST")
    return errs


def _check_env(env_example):
    errs = []
    try:
        env = parse_env(env_example)
        if env.get("BIND_IP") != LOOPBACK:
            errs.append(".env.example: BIND_IP must default to %s, got %r" % (LOOPBACK, env.get("BIND_IP")))
        port = as_port(env.get("SOCKS_PORT"), ".env.example SOCKS_PORT")
        last = as_port(env.get("UDP_PORT_LAST"), ".env.example UDP_PORT_LAST")
        count = None
        if "UDP_PORT_COUNT" in env:
            count = as_port(env["UDP_PORT_COUNT"], ".env.example UDP_PORT_COUNT")
        errs += _udp_range_errs(".env.example", port, last, count)
    except Policy as e:
        errs.append(str(e))
    return errs


# ------------------------------------------------------------------- driver


def read(root, rel):
    try:
        with open(os.path.join(root, rel), encoding="utf-8", newline="") as f:
            return f.read().replace("\r\n", "\n")
    except OSError as e:
        raise Policy("cannot read %s: %s" % (rel, e.strerror))


def load(root):
    wf = {}
    for p in sorted(glob.glob(os.path.join(root, ".github", "workflows", "*.y*ml"))):
        wf[os.path.relpath(p, root).replace(os.sep, "/")] = read(root, os.path.relpath(p, root))
    return {
        "dockerignore": read(root, ".dockerignore"),
        "dockerfile": read(root, "Dockerfile"),
        "compose": read(root, "compose.yaml"),
        "env": read(root, ".env.example"),
        "workflows": wf,
    }


def run_checks(inp, which):
    results = {}
    if "dockerignore" in which:
        results["dockerignore"] = check_dockerignore(inp["dockerignore"])
    if "pins" in which:
        results["pins"] = check_pins(inp["dockerfile"], inp["workflows"])
    if "compose" in which:
        results["compose"] = check_compose(inp["compose"], inp["env"])
    return results


def with_(inp, key, fn):
    out = dict(inp)
    if key == "workflows":
        out[key] = {k: fn(v) for k, v in inp[key].items()}
    else:
        out[key] = fn(inp[key])
    return out


def sub1(old, new):
    """Replace exactly one occurrence, or fail loudly (a stale mutation proves nothing)."""

    def fn(text):
        if text.count(old) < 1:
            raise Policy("self-test mutation target %r not found; update the self-test" % old)
        return text.replace(old, new, 1)

    return fn


def sub_re(pattern, new):
    def fn(text):
        out, n = re.subn(pattern, new, text, count=1, flags=re.M)
        if n != 1:
            raise Policy("self-test mutation pattern %r not found; update the self-test" % pattern)
        return out

    return fn


def self_test(inp):
    base = run_checks(inp, ("dockerignore", "pins", "compose"))
    bad = {k: v for k, v in base.items() if v}
    if bad:
        for k, v in bad.items():
            print("self-test: baseline '%s' is not clean:" % k, file=sys.stderr)
            for e in v:
                print("  " + e, file=sys.stderr)
        return 1

    first_wf = sorted(inp["workflows"])[0]

    def wf_mut(fn):
        out = dict(inp)
        out["workflows"] = dict(inp["workflows"])
        out["workflows"][first_wf] = fn(inp["workflows"][first_wf])
        return out

    def wf_pin_to(ref):
        return wf_mut(sub_re(r"(uses:\s*[\w./-]+)@[0-9a-f]{40}", r"\1@" + ref))

    cases = [
        # (name, check, mutated input, substring the violation must mention)
        ("dockerignore: '*' removed", "dockerignore", with_(inp, "dockerignore", sub_re(r"^\*$", "")), "first rule"),
        ("dockerignore: '*' not first", "dockerignore", with_(inp, "dockerignore", sub_re(r"^\*$", "!src/\n*")), "first rule"),
        ("dockerignore: extra !docs/", "dockerignore", with_(inp, "dockerignore", lambda t: t + "!docs/\n"), "unexpected"),
        ("dockerignore: extra !.env", "dockerignore", with_(inp, "dockerignore", lambda t: t + "!.env\n"), "unexpected"),
        ("dockerignore: !src/ dropped", "dockerignore", with_(inp, "dockerignore", sub_re(r"^!src/$", "")), "missing"),
        ("dockerignore: stray deny rule", "dockerignore", with_(inp, "dockerignore", lambda t: t + "build/\n"), "only '*'"),
        ("pins: HEV_COMMIT short", "pins", with_(inp, "dockerfile", sub_re(r"(HEV_COMMIT=[0-9a-f]{7})[0-9a-f]{33}", r"\1")), "40-hex"),
        ("pins: HEV_COMMIT branch", "pins", with_(inp, "dockerfile", sub_re(r"HEV_COMMIT=[0-9a-f]{40}", "HEV_COMMIT=main")), "40-hex"),
        ("pins: HEV_COMMIT uppercase", "pins", with_(inp, "dockerfile", lambda t: re.sub(r"(HEV_COMMIT=)([0-9a-f]{40})", lambda m: m.group(1) + m.group(2).upper().replace("0", "A"), t, count=1)), "40-hex"),
        ("pins: HEV_COMMIT missing", "pins", with_(inp, "dockerfile", sub_re(r"^ARG HEV_COMMIT=.*$", "ARG HEV_COMMIT")), "exactly one"),
        ("pins: uses @v4", "pins", wf_pin_to("v4"), "not pinned"),
        ("pins: uses @main", "pins", wf_pin_to("main"), "not pinned"),
        ("pins: uses @master", "pins", wf_pin_to("master"), "not pinned"),
        ("pins: uses short sha", "pins", wf_pin_to("3d3c42e"), "not pinned"),
        ("pins: uses no ref", "pins", wf_mut(sub_re(r"(uses:\s*[\w./-]+)@[0-9a-f]{40}", r"\1")), "no @"),
        ("compose: cap_drop ALL removed", "compose", with_(inp, "compose", sub_re(r"^(\s*)- ALL$", r"\1- NET_RAW")), "cap_drop"),
        ("compose: cap_drop missing", "compose", with_(inp, "compose", sub_re(r"^\s*cap_drop:\s*$", "    drop_caps:")), "cap_drop"),
        ("compose: cap_add extra SYS_ADMIN", "compose", with_(inp, "compose", sub1("      - KILL\n", "      - KILL\n      - SYS_ADMIN\n")), "cap_add"),
        ("compose: cap_add DAC_OVERRIDE back", "compose", with_(inp, "compose", sub1("      - KILL\n", "      - KILL\n      - DAC_OVERRIDE\n")), "cap_add"),
        ("compose: cap_add missing KILL", "compose", with_(inp, "compose", sub1("      - KILL\n", "")), "cap_add"),
        ("compose: cap_add duplicate", "compose", with_(inp, "compose", sub1("      - KILL\n", "      - KILL\n      - KILL\n")), "cap_add"),
        ("compose: no-new-privileges off", "compose", with_(inp, "compose", sub1("no-new-privileges:true", "no-new-privileges:false")), "no-new-privileges"),
        ("compose: security_opt missing", "compose", with_(inp, "compose", sub_re(r"^\s*security_opt:\s*$", "    sec_opt:")), "security_opt"),
        ("compose: bind default 0.0.0.0", "compose", with_(inp, "compose", lambda t: t.replace("${BIND_IP:-127.0.0.1}", "${BIND_IP:-0.0.0.0}")), "default bind IP"),
        ("compose: bind default absent", "compose", with_(inp, "compose", lambda t: t.replace("${BIND_IP:-127.0.0.1}", "${BIND_IP}")), "default bind IP"),
        ("compose: bind IP omitted", "compose", with_(inp, "compose", sub1('"${BIND_IP:-127.0.0.1}:${SOCKS_PORT:-1080}:${SOCKS_PORT:-1080}/tcp"', '"${SOCKS_PORT:-1080}:${SOCKS_PORT:-1080}/tcp"')), "must be"),
        ("compose: tcp host/container mismatch", "compose", with_(inp, "compose", sub1("${SOCKS_PORT:-1080}:${SOCKS_PORT:-1080}/tcp", "${SOCKS_PORT:-1080}:1080/tcp")), "differ"),
        ("compose: udp host/container mismatch", "compose", with_(inp, "compose", sub1("${SOCKS_PORT:-1080}-${UDP_PORT_LAST:-1111}/udp", "${SOCKS_PORT:-1080}-1111/udp")), "differ"),
        ("compose: udp missing", "compose", with_(inp, "compose", sub_re(r'^.*/udp".*$', "")), "missing udp"),
        ("compose: tcp missing", "compose", with_(inp, "compose", sub_re(r'^.*/tcp".*$', "")), "missing tcp"),
        ("compose: udp bind IP differs", "compose", with_(inp, "compose", sub1('"${BIND_IP:-127.0.0.1}:${SOCKS_PORT:-1080}-', '"${OTHER_IP:-127.0.0.1}:${SOCKS_PORT:-1080}-')), "bind-IP"),
        ("compose: udp range start != tcp", "compose", with_(inp, "compose", lambda t: t.replace("${SOCKS_PORT:-1080}-${UDP_PORT_LAST:-1111}:${SOCKS_PORT:-1080}-${UDP_PORT_LAST:-1111}", "1081-${UDP_PORT_LAST:-1111}:1081-${UDP_PORT_LAST:-1111}")), "must start"),
        ("compose: UDP_PORT_LAST defaults disagree", "compose", with_(inp, "compose", sub1("UDP_PORT_LAST: ${UDP_PORT_LAST:-1111}", "UDP_PORT_LAST: ${UDP_PORT_LAST:-1112}")), "disagree"),
        ("compose: default range too wide", "compose", with_(inp, "compose", lambda t: t.replace("${UDP_PORT_LAST:-1111}", "${UDP_PORT_LAST:-2104}")), "defaults"),
        ("compose: UDP_PORT_LAST not passed", "compose", with_(inp, "compose", sub_re(r"^\s+UDP_PORT_LAST:.*$", "")), "environment must pass"),
        ("compose: UDP_PORT_COUNT numeric default", "compose", with_(inp, "compose", sub1("${UDP_PORT_COUNT:-}", "${UDP_PORT_COUNT:-32}")), "derived"),
        ("env: UDP_PORT_LAST below SOCKS_PORT", "compose", with_(inp, "env", sub_re(r"^UDP_PORT_LAST=\d+$", "UDP_PORT_LAST=1079")), "UDP_PORT_LAST"),
        ("env: UDP range over 1024 ports", "compose", with_(inp, "env", sub_re(r"^UDP_PORT_LAST=\d+$", "UDP_PORT_LAST=2104")), "UDP_PORT_LAST"),
        ("env: UDP_PORT_COUNT inconsistent", "compose", with_(inp, "env", lambda t: t + "UDP_PORT_COUNT=33\n"), "UDP_PORT_COUNT"),
        ("env: SOCKS_PORT above UDP_PORT_LAST", "compose", with_(inp, "env", sub_re(r"^SOCKS_PORT=\d+$", "SOCKS_PORT=2000")), "UDP_PORT_LAST"),
        ("env: SOCKS_PORT not numeric", "compose", with_(inp, "env", sub_re(r"^SOCKS_PORT=\d+$", "SOCKS_PORT=abc")), "not a number"),
        ("env: UDP_PORT_LAST missing", "compose", with_(inp, "env", sub_re(r"^UDP_PORT_LAST=\d+$", "")), "not a number"),
        ("env: BIND_IP 0.0.0.0", "compose", with_(inp, "env", sub_re(r"^BIND_IP=.*$", "BIND_IP=0.0.0.0")), "BIND_IP"),
    ]

    failures = 0
    for name, check, mutated, needle in cases:
        errs = run_checks(mutated, (check,))[check]
        hit = [e for e in errs if needle in e]
        if not errs:
            print("FAIL  %-42s violation was NOT detected" % name)
            failures += 1
        elif not hit:
            print("FAIL  %-42s detected, but not for the expected reason %r: %s" % (name, needle, errs))
            failures += 1
        else:
            print("ok    %-42s rejected (%s)" % (name, hit[0]))
    covered = {c[1] for c in cases}
    for check in ("dockerignore", "pins", "compose"):
        if check not in covered:
            print("FAIL  no negative case for check %s" % check)
            failures += 1
    print("self-test: %d negative cases, %d failures" % (len(cases), failures))
    return 1 if failures else 0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    ap.add_argument("--check", action="append", choices=["dockerignore", "pins", "compose"])
    ap.add_argument("--self-test", action="store_true", help="run in-memory negative cases against every check")
    args = ap.parse_args(argv)
    try:
        inp = load(args.root)
        if args.self_test:
            return self_test(inp)
        results = run_checks(inp, args.check or ("dockerignore", "pins", "compose"))
    except Policy as e:
        print("check_policy: error: %s" % e, file=sys.stderr)
        return 2
    rc = 0
    for name, errs in results.items():
        if errs:
            rc = 1
            for e in errs:
                print("POLICY[%s] %s" % (name, e), file=sys.stderr)
        else:
            print("policy %-12s ok" % name)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
