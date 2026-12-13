"""python -m rea_shield fence [--source LABEL]   (text on stdin)
   python -m rea_shield fetch URL               (https only; prints a fenced page)"""
import sys

from .fence import fence


def _read_stdin():
    """Raw bytes: a target's invalid UTF-8 must not crash the fence (fence() decodes with replace)."""
    return getattr(sys.stdin, "buffer", sys.stdin).read()


def _emit(r):
    """Fenced text (flags included) to stdout; only a count to stderr, never target text."""
    out = getattr(sys.stdout, "buffer", None)
    if out is None:
        print(r.text)
    else:  # UTF-8 whatever the locale says, so printing cannot fail on target text
        sys.stdout.flush()
        out.write(r.text.encode("utf-8", "replace") + b"\n")
        out.flush()
    n = len(r.flags)
    print(f"rea-shield: {n} flag{'' if n == 1 else 's'}", file=sys.stderr)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if argv[:1] == ["fence"]:
        src = argv[argv.index("--source") + 1] if "--source" in argv else "stdin"
        r = fence(_read_stdin(), source=src)
        _emit(r)
        return 0
    if argv[:1] == ["fetch"] and len(argv) == 2:
        from .fetch import fetch_html
        try:
            html, final = fetch_html(argv[1])
        except (ValueError, RuntimeError, OSError) as e:
            print(f"fetch refused or failed: {e}", file=sys.stderr)
            return 2
        r = fence(html, source=final)
        _emit(r)
        return 0
    print(__doc__, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
