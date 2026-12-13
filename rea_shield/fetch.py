"""Fetch an https page without letting the target steer the request.

Every redirect hop is checked and pinned: https only, DNS resolved once, any
non-public answer refuses the whole fetch, and the checked IP is the one dialled.
Private, loopback, link-local, CGNAT and IPv4-hidden-in-IPv6 ranges are refused.
Body, redirect and time caps apply; the 30 s time cap is one deadline for the whole
fetch, enforced at connect, TLS handshake and every read and write. Stdlib only. Ported from a personal tool, MIT.
"""
import http.client
import ipaddress
import re
import socket
import ssl
import time
import urllib.parse

MAX_BYTES = 5 * 1024 * 1024
MAX_REDIRECTS = 5
FETCH_SECONDS = 30            # whole fetch, all hops
USER_AGENT = "rea-shield/0.1 (+defensive fetch)"
REDIRECTS = {301, 302, 303, 307, 308}
CGNAT = ipaddress.ip_network("100.64.0.0/10")
NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _is_public_ip(a):
    """True only for a globally routable unicast address, after unwrapping IPv4 hidden in IPv6."""
    ip = ipaddress.ip_address(a)
    if ip.version == 6:
        if ip.scope_id:
            return False
        embedded = [ip.ipv4_mapped, ip.sixtofour, ip.teredo and ip.teredo[1]]
        if ip in NAT64:
            embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if any(e and not _is_public_ip(str(e)) for e in embedded):
            return False
        if ip.is_site_local:  # fec0::/10, deprecated but still not public
            return False
    elif ip in CGNAT:
        return False
    return ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                                 or ip.is_reserved or ip.is_unspecified)


def _resolve_public(url):
    """https only; resolve ONCE; refuse if ANY answer is non-public. Returns (host, port, ip)."""
    u = urllib.parse.urlparse(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError(f"refusing non-https url: {url}")
    port = u.port or 443
    try:
        addrs = [ai[4][0] for ai in socket.getaddrinfo(u.hostname, port, type=socket.SOCK_STREAM)]
    except socket.gaierror as e:
        raise ValueError(f"cannot resolve {u.hostname}: {e}")
    if not addrs:
        raise ValueError(f"cannot resolve {u.hostname}: no addresses")
    for a in addrs:
        if not _is_public_ip(a):
            raise ValueError(f"refusing non-public address {a} for {u.hostname}")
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
    """Before every blocking read or write, the socket timeout is set to the time left.

    A per-call timeout alone lets a server drip one byte at a time forever; this makes
    the whole fetch share one deadline."""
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
            sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise
        sock._deadline = self._deadline
        self.sock = sock


def _decode(body, ctype):
    m = re.search(r"charset=([\w.:-]+)", ctype, re.I) or \
        re.search(rb"<meta[^>]+charset=[\"']?([\w.:-]+)", body[:4096], re.I)
    enc = m.group(1) if m else "utf-8"
    enc = enc.decode("ascii", "replace") if isinstance(enc, bytes) else enc
    try:
        return body.decode(enc, "replace")
    except LookupError:
        return body.decode("utf-8", "replace")


def fetch_html(url):
    """GET an https page with every hop checked and pinned. Returns (html, final_url)."""
    deadline = time.monotonic() + FETCH_SECONDS
    try:
        return _fetch(url, deadline)
    except socket.timeout:
        raise ValueError(f"timed out fetching {url} (limit {FETCH_SECONDS} s for the whole fetch)")


def _fetch(url, deadline):
    for hop in range(MAX_REDIRECTS + 1):
        host, port, ip = _resolve_public(url)
        u = urllib.parse.urlparse(url)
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
                raise RuntimeError(f"fetch failed: HTTP {r.status} for {url}")
            ctype = r.getheader("Content-Type") or ""
            if "text/html" not in ctype and "application/xhtml+xml" not in ctype:
                raise ValueError(f"not an HTML page (content-type: {ctype})")
            if int(r.getheader("Content-Length") or 0) > MAX_BYTES:
                raise ValueError(f"page too large (over {MAX_BYTES // 2**20} MB): {url}")
            chunks, size = [], 0
            while True:
                c = r.read1(65536)  # each underlying recv gets only the time left
                if not c:
                    break
                size += len(c)
                if size > MAX_BYTES:
                    raise ValueError(f"page too large (over {MAX_BYTES // 2**20} MB): {url}")
                chunks.append(c)
            return _decode(b"".join(chunks), ctype), url
        finally:
            conn.close()
    raise ValueError(f"too many redirects (more than {MAX_REDIRECTS})")
