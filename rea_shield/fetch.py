"""Fetch an https page without letting the target steer the request.

Every redirect hop is checked and pinned: https only, the name resolved once per hop, any
non-public answer (an explicit IANA special-purpose list, below) refuses the whole fetch,
and the checked IP is the one dialled. One 30 s deadline covers the whole fetch: each DNS
lookup, connect, TLS handshake and socket read or write gets only the time left. Body and
redirect caps apply. Stdlib only. Ported from a personal tool, MIT.
"""
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
import urllib.parse

MAX_BYTES = 5 * 1024 * 1024
MAX_REDIRECTS = 5
FETCH_SECONDS = 30            # whole fetch, all hops
USER_AGENT = "rea-shield/0.1 (+defensive fetch)"
REDIRECTS = {301, 302, 303, 307, 308}

# The address policy is this explicit list, not ipaddress's is_global/is_private: those
# change between Python versions (3.9 calls 192.0.0.8 and 3fff::1 global; 3.13 does not).
# Source: the IANA IPv4 and IPv6 Special-Purpose Address Registries, refusing every block
# that is not globally reachable, plus a few that are but are anycast/relay plumbing.
_V4_BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8",        # "this network"
    "10.0.0.0/8",       # private
    "100.64.0.0/10",    # CGNAT shared space
    "127.0.0.0/8",      # loopback
    "169.254.0.0/16",   # link-local (cloud metadata lives here)
    "172.16.0.0/12",    # private
    "192.0.0.0/24",     # IETF protocol assignments (incl. dummy 192.0.0.8, PCP/TURN anycast)
    "192.0.2.0/24",     # TEST-NET-1
    "192.88.99.0/24",   # deprecated 6to4 relay anycast
    "192.168.0.0/16",   # private
    "198.18.0.0/15",    # benchmarking
    "198.51.100.0/24",  # TEST-NET-2
    "203.0.113.0/24",   # TEST-NET-3
    "224.0.0.0/4",      # multicast
    "240.0.0.0/4",      # reserved, incl. limited broadcast 255.255.255.255
)]
# IPv6 must sit in global unicast 2000::/3. That alone refuses loopback, unspecified,
# IPv4-mapped/compatible, NAT64 (64:ff9b::/96 and local-use 64:ff9b:1::/48), discard
# (100::/64), dummy (100:0:0:1::/64), SRv6 SIDs (5f00::/16), ULA, link-local, site-local
# and multicast. Inside 2000::/3 these are refused too:
_V6_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")
_V6_BLOCKED = [ipaddress.ip_network(n) for n in (
    "2001::/23",        # IETF protocol assignments (incl. Teredo 2001::/32, benchmarking, ORCHID)
    "2001:db8::/32",    # documentation
    "2002::/16",        # 6to4 (IPv4 hidden in IPv6)
    "3fff::/20",        # documentation (RFC 9637)
)]


def _is_public_ip(a):
    """True only for an address outside every special-purpose block listed above."""
    ip = ipaddress.ip_address(a)
    if ip.version == 4:
        return not any(ip in n for n in _V4_BLOCKED)
    if ip.scope_id:
        return False
    return ip in _V6_GLOBAL_UNICAST and not any(ip in n for n in _V6_BLOCKED)


class FetchError(ValueError):
    """A refusal or failure whose message is fixed text: never a URL, header or other
    target-controlled string, so it is safe to print outside the fence."""


def source_label(url):
    """The URL's origin, scheme://host[:port]: safe to show as a source label. No userinfo,
    path, query or fragment, since any of them can carry a token."""
    u = urllib.parse.urlsplit(url)
    host = u.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    try:
        port = f":{u.port}" if u.port else ""
    except ValueError:
        port = ""
    return f"{u.scheme}://{host}{port}"


def _getaddrinfo(host, port, deadline):
    """socket.getaddrinfo with the fetch deadline: it has no timeout of its own, so it runs
    in a daemon thread and is abandoned when the time is up."""
    box = {}

    def run():
        try:
            box["addrs"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except BaseException as e:  # handed back to the caller below
            box["error"] = e
    t = threading.Thread(target=run, name="rea-shield-dns", daemon=True)
    t.start()
    t.join(_time_left(deadline))
    if t.is_alive():
        raise socket.timeout("DNS lookup ran past the fetch deadline")
    if "error" in box:
        raise box["error"]
    return box["addrs"]


def _resolve_public(url, deadline):
    """https only; resolve ONCE per hop, within the deadline; refuse if ANY answer is
    non-public. Returns (host, port, ip)."""
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise FetchError("refusing a non-https url")
    port = u.port or 443
    try:
        addrs = [ai[4][0] for ai in _getaddrinfo(u.hostname, port, deadline)]
    except socket.gaierror:
        raise FetchError("cannot resolve the host name")
    if not addrs:
        raise FetchError("cannot resolve the host name")
    if not all(_is_public_ip(a) for a in addrs):
        raise FetchError("refusing a non-public address")
    return u.hostname, port, addrs[0]


def _dial(addr, timeout):  # seam for tests
    return socket.create_connection(addr, timeout=timeout)


def _ssl_context():  # seam for tests
    return ssl.create_default_context()


def _time_left(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise socket.timeout("fetch deadline passed")
    return left


class _DeadlineSSLSocket(ssl.SSLSocket):
    """Sets the socket timeout to the time left before every blocking read or write, so a
    server dripping one byte at a time cannot outlast the one fetch deadline."""
    _deadline = None

    def _arm(self):
        if self._deadline is not None:
            self.settimeout(_time_left(self._deadline))

    def recv(self, *a, **k):
        self._arm()
        return super().recv(*a, **k)

    def recv_into(self, *a, **k):
        self._arm()
        return super().recv_into(*a, **k)

    def send(self, *a, **k):
        self._arm()
        return super().send(*a, **k)


class _PinnedHTTPS(http.client.HTTPSConnection):
    """Connects to the already-checked IP; SNI, Host header and cert check use the hostname."""

    def __init__(self, host, port, ip, deadline):
        super().__init__(host, port, timeout=_time_left(deadline), context=_ssl_context())
        self._ip = ip
        self._deadline = deadline

    def connect(self):
        raw = _dial((self._ip, self.port), _time_left(self._deadline))
        try:
            raw.settimeout(_time_left(self._deadline))  # bounds the whole TLS handshake
            self._context.sslsocket_class = _DeadlineSSLSocket
            # A TCP close without TLS close_notify is an error, not an end of body: an
            # attacker on the path could otherwise cut a close-delimited page short.
            sock = self._context.wrap_socket(raw, server_hostname=self.host,
                                             suppress_ragged_eofs=False)
        except BaseException:
            raw.close()
            raise
        sock._deadline = self._deadline
        self.sock = sock


HTML_TYPES = {"text/html", "application/xhtml+xml"}
_TCHAR = frozenset("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")


def _media_type(value):
    """(lowercased type/subtype, charset or None) from one Content-Type value, or ("", None) if
    it holds a control character or a parameter not name=token or name="text". Plain splits, no
    regex; a quoted value may not hold ';', '"' or backslash (stricter than RFC 9110)."""
    if any(c < " " and c != "\t" or c == "\x7f" for c in value):
        return "", None
    mtype, *params = value.split(";")
    charset = None
    for p in (p.strip(" \t") for p in params):
        name, eq, val = p.partition("=")
        quoted = len(val) >= 2 and val[0] == val[-1] == '"' and not set(val[1:-1]) & set('"\\')
        if p and not (eq and name and set(name) <= _TCHAR and (quoted or val and set(val) <= _TCHAR)):
            return "", None
        if name.lower() == "charset":
            charset = val.strip('"')
    return mtype.strip(" \t").lower(), charset


def _decode(body, charset):
    m = None if charset else re.search(rb"<meta[^>]+charset=[\"']?([\w.:-]+)", body[:4096], re.I)
    enc = charset or (m.group(1).decode("ascii", "replace") if m else "utf-8")
    try:
        return body.decode(enc, "replace")
    except (LookupError, ValueError):  # unknown codec, or a name with a NUL in it
        return body.decode("utf-8", "replace")


def _check_framing(r):
    """http.client frames the body and raises IncompleteRead if it comes up short. These
    rules leave it nothing to guess (RFC 9112 6.3): no Transfer-Encoding with Content-Length,
    no coding but exactly "chunked", one plain-digit Content-Length that http.client agrees with."""
    te = r.msg.get_all("Transfer-Encoding") or []
    cl = r.msg.get_all("Content-Length") or []
    if te and (cl or len(te) > 1 or te[0].lower() != "chunked" or not r.chunked):
        raise FetchError("bad response")
    if cl:
        v = cl[0].strip(" \t")
        if len(cl) > 1 or not (v.isascii() and v.isdigit()) or len(v) > 18 or r.length != int(v):
            raise FetchError("bad response")


def fetch_html(url):
    """GET an https page with every hop checked and pinned. Returns (html, final_url).
    A DNS lookup past the deadline is abandoned, not cancelled: its daemon thread can outlive
    this call, so a long-lived caller should bound its own fetch rate during a DNS outage."""
    deadline = time.monotonic() + FETCH_SECONDS
    try:
        return _fetch(url, deadline)
    except (http.client.IncompleteRead, ssl.SSLEOFError):  # cut short, or TCP closed without TLS close_notify
        raise FetchError("incomplete response")
    except http.client.HTTPException:  # bad status line, bad chunk size, too many headers
        raise FetchError("bad response")
    except socket.timeout:
        raise FetchError(f"timed out (limit {FETCH_SECONDS:g} s for the whole fetch)")


def _fetch(url, deadline):
    too_large = f"page too large (over {MAX_BYTES // 2**20} MB)"
    for _ in range(MAX_REDIRECTS + 1):
        host, port, ip = _resolve_public(url, deadline)
        u = urllib.parse.urlsplit(url)  # urlsplit keeps ";params" in the path
        conn = _PinnedHTTPS(host, port, ip, deadline)
        try:
            conn.request("GET", (u.path or "/") + (f"?{u.query}" if u.query else ""),
                         headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml"})
            r = conn.getresponse()
            loc = r.getheader("Location")
            if r.status in REDIRECTS and loc:
                url = urllib.parse.urljoin(url, loc.strip()).split("#")[0]
                continue
            if not 200 <= r.status < 300:
                raise FetchError(f"fetch failed: HTTP {int(r.status)}")
            _check_framing(r)
            types = r.msg.get_all("Content-Type") or []
            if len(types) > 1:
                raise FetchError("bad response")
            ctype, charset = _media_type(types[0] if types else "")
            if ctype not in HTML_TYPES:
                raise FetchError("not an HTML page")
            if r.length is not None:  # Content-Length: read exactly that, or IncompleteRead
                if r.length > MAX_BYTES:
                    raise FetchError(too_large)
                body = r.read()
            else:  # chunked or read to the TLS close; one byte over the cap is enough to refuse
                body = r.read(MAX_BYTES + 1)
                if len(body) > MAX_BYTES:
                    raise FetchError(too_large)
            return _decode(body, charset), url
        finally:
            conn.close()
    raise FetchError(f"too many redirects (more than {MAX_REDIRECTS})")
