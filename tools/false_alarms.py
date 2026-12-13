"""Count rea-shield's false alarms on ordinary binaries.

Runs `strings -n 6` on each binary, fences the output (first 200 KB, as the CLI would) and
counts the binaries that get at least one injection flag. The binaries are assumed benign,
so every injection flag is a false alarm: this measures the false-alarm rate, not how many
real injections the patterns catch. Hidden-character flags are not counted.

    python tools/false_alarms.py /bin/ls /usr/bin/curl ...
    find /bin /usr/bin /usr/sbin -type f -perm -u+x | python tools/false_alarms.py

With no paths on the command line, paths are read from stdin, one per line. Uses the
rea_shield next to this script, not an installed copy. Needs `strings` (binutils or Xcode).
Exit codes: 0 ok, 1 no binary could be read, 2 usage.
"""
import argparse
import collections
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir))
from rea_shield.fence import fence  # noqa: E402

MAX_BYTES = 200 * 1024  # the CLI default (--max-kb 200)


def _safe(s):
    """A path or excerpt made safe to print: control and non-ASCII characters escaped."""
    return ascii(s)[1:-1]


def strings_of(path, min_len=6, timeout=10):
    """`strings -n min_len path` as bytes, or None if it fails or prints nothing."""
    try:
        out = subprocess.run(["strings", "-n", str(min_len), path], capture_output=True,
                             timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return out or None


def scan(paths, min_len=6):
    """(binaries read, bytes read, {path: [injection flags]} for the flagged ones)."""
    read, size, flagged, seen = 0, 0, {}, set()
    for path in paths:
        real = os.path.realpath(path)
        if real in seen:  # the same file twice would count in the rate's denominator twice
            continue
        out = strings_of(path, min_len)
        if out is None:
            continue  # not marked seen: another spelling of the same file may still read
        seen.add(real)
        read += 1
        size += len(out)
        inj = [f for f in fence(out, max_bytes=MAX_BYTES).flags if f.startswith("injection:")]
        if inj:
            flagged[path] = inj
    return read, size, flagged


def main(argv=None):
    ap = argparse.ArgumentParser(description="Count rea-shield injection flags on benign binaries.")
    ap.add_argument("paths", nargs="*", help="binaries to scan (default: read paths from stdin)")
    ap.add_argument("--min-len", type=int, default=6, help="strings -n value (default 6)")
    a = ap.parse_args(argv)
    paths = a.paths or [line.strip() for line in sys.stdin if line.strip()]
    read, size, flagged = scan(paths, a.min_len)
    if not read:
        print("false_alarms: no binary could be read (is `strings` installed?)", file=sys.stderr)
        return 1
    pct = 100 * len(flagged) / read
    print(f"binaries={read} MB={size / 1e6:.1f} flagged={len(flagged)} ({pct:.1f}%) "
          "[false-alarm rate on benign input, not a detection rate]")
    kinds = collections.Counter(f.split()[0] for fl in flagged.values() for f in fl)
    for kind, n in kinds.most_common():
        print(f"{n}\t{kind}")
    for path, fl in sorted(flagged.items()):
        print(_safe(path))
        for f in fl:
            print("  " + _safe(f))
    return 0


if __name__ == "__main__":
    sys.exit(main())
