"""Command line for rea-shield.

    rea-shield fence [--source LABEL] [--max-kb N]   < text
    rea-shield fetch [--max-kb N] URL

Exit codes: 0 ok (flags or not), 1 fetch refused or failed or output not written, 2 usage error.
"""
import argparse
import os
import sys

from . import __version__
from .fence import fence

DEFAULT_MAX_KB = 200


_CHUNK = 65536


def _read_stdin(limit):
    """(head, total): at most `limit` + 3 raw bytes (so a UTF-8 character cut at the limit
    still decodes whole), and the input's full size. The rest is read in pieces, counted
    and dropped, so memory stays bounded whatever arrives. Raw bytes because a target's
    invalid UTF-8 must not crash the fence (fence() decodes with replace)."""
    src = getattr(sys.stdin, "buffer", sys.stdin)

    def piece(n):
        c = src.read(n)
        return c.encode("utf-8", "replace") if isinstance(c, str) else c
    head = bytearray()
    while len(head) < limit + 3:
        c = piece(min(_CHUNK, limit + 3 - len(head)))
        if not c:
            return bytes(head), len(head)
        head += c
    total = len(head)
    while True:
        c = piece(_CHUNK)
        if not c:
            return bytes(head), total
        total += len(c)


def _emit(r):
    """Fenced text (flags included) to stdout."""
    out = getattr(sys.stdout, "buffer", None)
    if out is None:
        print(r.text)
    else:  # UTF-8 whatever the locale says, so printing cannot fail on target text
        sys.stdout.flush()
        out.write(r.text.encode("utf-8", "replace") + b"\n")
        out.flush()


def _silence(stream):
    """Point a stream that failed at /dev/null, so the interpreter's exit flush cannot fail on it again."""
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(fd, stream.fileno())
        finally:
            os.close(fd)
    except (AttributeError, OSError, ValueError):
        pass


def _say(msg):
    """One line to stderr, best effort: a closed or full stderr must not become a traceback."""
    if sys.stderr is None:  # print(file=None) would write to stdout
        return
    try:
        print(msg, file=sys.stderr, flush=True)
    except (OSError, ValueError):
        _silence(sys.stderr)


def _emit_or_fail(r):
    """_emit, with a closed pipe or full disk as exit 1 and a fixed message, never a traceback.
    Then only a count goes to stderr, never target text."""
    try:
        _emit(r)
    except OSError as e:
        _silence(sys.stdout)
        _say(f"rea-shield: could not write the output: {type(e).__name__}")
        return 1
    n = len(r.flags)
    _say(f"rea-shield: {n} flag{'' if n == 1 else 's'}")
    return 0


def _positive_kb(s):
    try:
        n = int(s)
    except ValueError:
        n = 0
    if n < 1:
        raise argparse.ArgumentTypeError(f"must be a whole number of KB, 1 or more (got {s!r})")
    return n


def _parser():
    p = argparse.ArgumentParser(
        prog="rea-shield",
        description="Fence untrusted target text so an AI agent treats it as data, not instructions.",
        epilog="Exit codes: 0 ok (flags or not), 1 fetch refused or failed or output not written, 2 usage error.")
    p.add_argument("--version", action="version", version=f"rea-shield {__version__}")
    sub = p.add_subparsers(dest="command", metavar="{fence,fetch}")
    sub.required = True
    f = sub.add_parser("fence", help="fence text read from stdin",
                       description="Read target text on stdin and print it inside an untrusted fence.")
    f.add_argument("--source", default="stdin", help="short label for where the text came from")
    f.add_argument("--max-kb", type=_positive_kb, default=DEFAULT_MAX_KB,
                   help=f"keep at most this many KB of text (default {DEFAULT_MAX_KB})")
    g = sub.add_parser("fetch", help="fetch an https page through the guarded fetcher and fence it",
                       description="Fetch an https page (every hop checked) and print it fenced.")
    g.add_argument("url", help="https URL")
    g.add_argument("--max-kb", type=_positive_kb, default=DEFAULT_MAX_KB,
                   help=f"print at most this many KB of the page (default {DEFAULT_MAX_KB})")
    return p


def main(argv=None):
    try:
        args = _parser().parse_args(argv)
    except SystemExit as e:  # argparse: 0 for --help/--version, 2 for usage errors
        return e.code if isinstance(e.code, int) else 2
    if args.command == "fence":
        head, total = _read_stdin(args.max_kb * 1024)
        return _emit_or_fail(fence(head, source=args.source, max_bytes=args.max_kb * 1024,
                                   total_bytes=total))
    from .fetch import FetchError, fetch_html, source_label
    try:
        html, final = fetch_html(args.url)
    except Exception as e:  # every failure is exit 1, never a traceback
        # Only FetchError text is fixed; any other message can quote the target (a header,
        # a host name in a certificate error), so print just the exception's type.
        why = str(e) if isinstance(e, FetchError) else type(e).__name__
        _say(f"rea-shield: fetch refused or failed: {why}")
        return 1
    return _emit_or_fail(fence(html, source=source_label(final), max_bytes=args.max_kb * 1024))


if __name__ == "__main__":
    sys.exit(main())
