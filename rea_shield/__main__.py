"""python -m rea_shield fence [--source LABEL]   (text on stdin)
   python -m rea_shield fetch URL               (https only; prints a fenced page)"""
import sys

from .fence import fence


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if argv[:1] == ["fence"]:
        src = argv[argv.index("--source") + 1] if "--source" in argv else "stdin"
        r = fence(sys.stdin.read(), source=src)
        print(r.text)
        for f in r.flags:
            print("FLAG", f, file=sys.stderr)
        return 0
    if argv[:1] == ["fetch"] and len(argv) == 2:
        from .fetch import fetch_html
        try:
            html, final = fetch_html(argv[1])
        except (ValueError, RuntimeError, OSError) as e:
            print(f"fetch refused or failed: {e}", file=sys.stderr)
            return 2
        r = fence(html, source=final)
        print(r.text)
        for f in r.flags:
            print("FLAG", f, file=sys.stderr)
        return 0
    print(__doc__, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
