#!/usr/bin/env python3
"""
CODACK — website/host source-exposure scanner & asset mirror.

Two complementary actions, picked automatically from the target or forced
with -m:
  leak   : probes a built-in list of well-known source-leak paths
           (.git/HEAD, .env, composer.json, backup.zip, ...) and reports
           which ones a site actually serves. Never dumps a repository
           automatically — it only flags that one is exposed so you can
           fix it; recovering the exposed files is a deliberate follow-up,
           not something this tool does for you.
  mirror : crawls a site (same host, bounded depth/pages) and downloads
           the HTML pages plus the CSS/JS files they reference, i.e. the
           source actually served to a browser — not a vulnerability.
  port   : for a bare host/IP (no URL), probes common web and source-
           control-service ports (http/https, git-daemon, svn, gitea...)
           so you know where to point the other two actions.

Authorized use only. Only target hosts/sites you own or have written
permission to test. Unauthorized scanning is illegal in many
jurisdictions. Respects robots.txt by default (--ignore-robots to skip).
Stdlib only, no external dependencies.
"""
from __future__ import annotations

import argparse
import http.client
import os
import random
import re
import socket
import ssl
import sys
import time
import urllib.robotparser as robotparser
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit, urljoin, urlunsplit


# ----------------------------------------------------------------------------
# Colors — orange/white family for the banner (per spec); normal output
# keeps a few functional colors (green=ok/found, red=exposed/error,
# cyan=info, grey=dim) so results stay readable.
# ----------------------------------------------------------------------------

def clean(s):
    return "".join(ch if ch.isprintable() else "?" for ch in str(s))


class C:
    RESET    = "\033[0m"
    BOLD     = "\033[1m"
    DIM      = "\033[2m"
    ORANGE1  = "\033[38;5;208m"  # bright orange
    ORANGE2  = "\033[38;5;202m"  # deep/red-orange
    ORANGE3  = "\033[38;5;214m"  # amber orange
    WHITE1   = "\033[38;5;255m"  # bright white
    WHITE2   = "\033[38;5;250m"  # soft white/grey
    GREEN    = "\033[38;5;46m"
    RED      = "\033[38;5;196m"
    CYAN     = "\033[38;5;51m"
    GREY     = "\033[38;5;245m"

    @classmethod
    def strip(cls):
        for name in ("RESET", "BOLD", "DIM", "ORANGE1", "ORANGE2", "ORANGE3",
                     "WHITE1", "WHITE2", "GREEN", "RED", "CYAN", "GREY"):
            setattr(cls, name, "")


BANNER = r"""
  ____ ___  ____    _    ____ _  __
 / ___/ _ \|  _ \  / \  / ___| |/ /
| |  | | | | | | |/ _ \| |   | ' /
| |__| |_| | |_| / ___ \ |___| . \
 \____\___/|____/_/   \_\____|_|\_\
"""


def print_banner():
    lines = BANNER.strip("\n").splitlines()
    palette = [C.ORANGE1, C.WHITE1, C.ORANGE2, C.WHITE2, C.ORANGE1]
    for i, line in enumerate(lines):
        print(f"{palette[i % len(palette)]}{C.BOLD}{line}{C.RESET}")
    print(f"{C.GREY}      website/host source-exposure scanner & mirror  ·  "
          f"authorized use only{C.RESET}\n")


USER_AGENT = "Codack/1.0 (+authorized security testing)"

# ----------------------------------------------------------------------------
# Leak mode — well-known paths that should never be publicly served.
# ----------------------------------------------------------------------------
LEAK_PATHS = [
    ".git/HEAD", ".git/config", ".git/index", ".git/logs/HEAD", ".gitignore",
    ".svn/entries", ".svn/wc.db", ".hg/hgrc",
    ".env", ".env.local", ".env.production", ".env.backup", ".env.save",
    "composer.json", "composer.lock", "package.json", "package-lock.json",
    "yarn.lock", "Gemfile", "Gemfile.lock", "requirements.txt", "Pipfile",
    "Pipfile.lock", "go.mod", "go.sum", "Cargo.toml", "Cargo.lock",
    "web.config", "docker-compose.yml", "docker-compose.yaml", "Dockerfile",
    ".dockerignore", "config.php.bak", "config.php.old", "config.php~",
    "config.php.save", "wp-config.php.bak", "wp-config.php.save",
    "wp-config.php~", "settings.py.bak", "database.yml", "secrets.yml",
    "credentials.json", "id_rsa", "id_rsa.pub", ".htpasswd", ".htaccess",
    "backup.zip", "backup.tar.gz", "backup.sql", "backup.sql.gz", "dump.sql",
    "db.sql", "database.sql", "site.zip", "www.zip", "www.tar.gz",
    "swagger.json", "openapi.json", "api-docs.json",
    ".well-known/security.txt", ".DS_Store", "Thumbs.db",
    ".idea/workspace.xml", ".vscode/settings.json", "npm-debug.log",
    "error_log", "debug.log", "phpinfo.php", "info.php", "server-status",
    "actuator/env", "actuator/configprops", "_profiler/phpinfo",
    "sftp-config.json", ".npmrc", ".pypirc",
]

# Paths whose mere exposure means "a repository/VCS history is browsable
# here", worth a louder warning than a generic file leak.
REPO_MARKERS = {".git/HEAD": "git", ".git/config": "git", ".svn/entries": "svn",
                ".svn/wc.db": "svn", ".hg/hgrc": "hg"}


def http_get(scheme, host, port, path, timeout, insecure, max_bytes=65536,
             method="GET"):
    conn = None
    try:
        if scheme == "https":
            ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request(method, path, headers={
            "User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close",
        })
        resp = conn.getresponse()
        body = resp.read(max_bytes)
        # resp.read(max_bytes) silently stops at that cap. Content-Length is
        # not a reliable truncation check by itself — a chunked response (no
        # Content-Length at all, common behind a reverse proxy or a dynamic
        # app server) would never trip it. Try reading one more byte instead:
        # if there's still data behind the cap, this is authoritative
        # regardless of headers.
        truncated = bool(resp.read(1))
        length = resp.getheader("Content-Length")
        size = int(length) if length and length.isdigit() else len(body)
        return {"status": resp.status, "size": size, "body": body, "error": None,
                "truncated": truncated, "headers": dict(resp.getheaders())}
    except Exception as exc:
        return {"status": None, "size": 0, "body": b"", "error": clean(exc),
                "truncated": False, "headers": {}}
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def _rand_token(rng):
    return "codack-" + "".join(rng.choice("0123456789abcdef") for _ in range(10))


def mode_leak(args, scheme, host, port, base_path):
    rng = random.Random()
    print(f"{C.GREY}Probing {len(LEAK_PATHS)} known leak paths on "
          f"{scheme}://{host}:{port}{base_path} (timeout {args.timeout}s, "
          f"{args.workers} workers)…{C.RESET}\n")

    # Baseline against a random nonexistent path, to filter soft-404 pages
    # that return 200 for everything (so a plain "not found" page doesn't
    # get reported as dozens of fake leaks).
    baseline_path = base_path + _rand_token(rng)
    baseline = http_get(scheme, host, port, baseline_path, args.timeout, args.insecure)
    soft_404_size = baseline["size"] if baseline["status"] == 200 else None
    if soft_404_size is not None:
        print(f"{C.GREY}Note: this host returns 200 for unknown paths "
              f"(soft-404, {soft_404_size} bytes) — filtering matches of "
              f"that exact size.{C.RESET}\n")

    def probe(rel):
        path = base_path + rel
        r = http_get(scheme, host, port, path, args.timeout, args.insecure)
        r["rel"] = rel
        r["path"] = path
        return r

    exposed = []
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(probe, rel) for rel in LEAK_PATHS]
        for fut in as_completed(futs):
            r = fut.result()
            if r["error"]:
                if args.verbose:
                    print(f"  {C.GREY}{r['rel']:<35} error: {r['error']}{C.RESET}")
                continue
            if r["status"] != 200 or r["size"] == 0:
                continue
            if soft_404_size is not None and r["size"] == soft_404_size:
                continue
            exposed.append(r)

    for r in sorted(exposed, key=lambda x: x["rel"]):
        marker = REPO_MARKERS.get(r["rel"])
        if marker:
            print(f"  {C.RED}{C.BOLD}EXPOSED{C.RESET} {C.BOLD}{r['path']:<40}{C.RESET} "
                  f"{C.GREY}{r['size']:>8} bytes{C.RESET}")
            print(f"      {C.RED}→ a {marker} repository looks browsable here — "
                  f"treat the whole working tree/history as leaked.{C.RESET}")
        else:
            print(f"  {C.ORANGE1}{C.BOLD}found  {C.RESET}{C.BOLD}{r['path']:<40}{C.RESET} "
                  f"{C.GREY}{r['size']:>8} bytes{C.RESET}")

    print(f"\n{C.GREY}{len(exposed)} exposed path(s) out of {len(LEAK_PATHS)} "
          f"probed.{C.RESET}")
    if exposed:
        print(f"{C.GREY}Remediation: remove/deny-serve these paths (nginx/"
              f"Apache rule or move them out of the web root) — don't rely "
              f"on obscurity.{C.RESET}")
    return 0, exposed


# ----------------------------------------------------------------------------
# Mirror mode — crawl + download the HTML/CSS/JS actually served.
# ----------------------------------------------------------------------------
LINK_RE = re.compile(
    r"""(?:href|src)\s*=\s*["']([^"'#]+?\.(?:css|js|mjs))["']""", re.IGNORECASE)
PAGE_LINK_RE = re.compile(r"""href\s*=\s*["']([^"'#]+?)["']""", re.IGNORECASE)
SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s*]+)")
NON_PAGE_EXT = re.compile(
    r"""\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|otf|
        pdf|zip|gz|mp4|webm|mp3|json|xml)$""", re.IGNORECASE | re.VERBOSE)


def fetch_robots(scheme, host, port, timeout):
    rp = robotparser.RobotFileParser()
    rp.set_url(f"{scheme}://{host}:{port}/robots.txt")
    try:
        r = http_get(scheme, host, port, "/robots.txt", timeout, False)
        if r["status"] == 200:
            rp.parse(r["body"].decode("utf-8", "replace").splitlines())
        else:
            rp.allow_all = True
    except Exception:
        rp.allow_all = True
    return rp


def trunc_note(r):
    if r.get("truncated"):
        return f"  {C.RED}(truncated at --max-file-size, saved file is incomplete){C.RESET}"
    return ""


def _save_asset(outdir, host, path, data):
    # host can come from a URL found inside a crawled page (--all-hosts);
    # a page can embed e.g. <script src="http://../evil.js"> or "//../x.css",
    # whose urlsplit().hostname is literally "..". Used as-is in the join
    # below that would write one directory above outdir — block the two
    # path segments that escape or no-op ("..", ".") and any empty value.
    if not host or host in (".", ".."):
        host = "_invalid-host"
    rel = path.lstrip("/") or "index.html"
    if rel.endswith("/"):
        rel += "index.html"
    if any(seg in ("..", ".") for seg in rel.split("/")):
        rel = "/".join(s for s in rel.split("/") if s not in ("", "..", "."))
        rel = rel or "index.html"
    dest = os.path.join(outdir, host, rel)
    root = os.path.realpath(outdir)
    if os.path.commonpath([os.path.realpath(dest), root]) != root:
        raise ValueError("refusing to write outside output directory")
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as f:
        f.write(data)
    return dest


def save_asset(outdir, host, path, data):
    try:
        return _save_asset(outdir, host, path, data)
    except (ValueError, OSError):
        return None


def mode_mirror(args, scheme, host, port, base_path):
    robots = None if args.ignore_robots else fetch_robots(scheme, host, port, args.timeout)
    start = f"{scheme}://{host}:{port}{base_path}"
    seen_pages = set()
    seen_assets = set()
    queue = [(start, 0)]
    saved = []
    t0 = time.time()

    def allowed(url):
        if robots is None:
            return True
        try:
            return robots.can_fetch(USER_AGENT, url)
        except Exception:
            return True

    def fetch(url):
        parts = urlsplit(url)
        p = parts.path or "/"
        if parts.query:
            p = f"{p}?{parts.query}"
        return http_get(parts.scheme, parts.hostname,
                         parts.port or (443 if parts.scheme == "https" else 80),
                         p, args.timeout, args.insecure,
                         max_bytes=args.max_file_size), parts

    print(f"{C.GREY}Mirroring {start} — depth {args.depth}, max "
          f"{args.max_pages} pages, {args.delay}s delay between page "
          f"fetches, into {os.path.join(args.output, host)}/{C.RESET}\n")

    while queue and len(seen_pages) < args.max_pages:
        url, depth = queue.pop(0)
        if url in seen_pages:
            continue
        if not allowed(url):
            if args.verbose:
                print(f"  {C.GREY}skip (robots.txt): {clean(url)}{C.RESET}")
            continue
        seen_pages.add(url)
        r, parts = fetch(url)
        if r["error"] or r["status"] != 200:
            if args.verbose:
                print(f"  {C.GREY}{clean(url)} -> {r['status'] or r['error']}{C.RESET}")
            if args.delay:
                time.sleep(args.delay)
            continue
        dest = save_asset(args.output, host, parts.path, r["body"])
        if dest is None:
            continue
        saved.append(dest)
        print(f"  {C.WHITE1}page{C.RESET}   {C.BOLD}{clean(url):<60}{C.RESET} "
              f"{C.GREY}{r['size']:>8} bytes{C.RESET}{trunc_note(r)}")

        text = r["body"].decode("utf-8", "replace")
        asset_urls = {urljoin(url, m) for m in LINK_RE.findall(text)}

        def grab_asset(asset_url):
            au = urlsplit(asset_url)
            if au.hostname != host and not args.all_hosts:
                return None
            ar, aparts = fetch(asset_url)
            if ar["error"] or ar["status"] != 200:
                return None
            adest = save_asset(args.output, au.hostname or host, aparts.path, ar["body"])
            if adest is None:
                return None
            sm = SOURCEMAP_RE.search(ar["body"].decode("utf-8", "replace")[-2000:])
            return (adest, ar["size"], asset_url, ar["truncated"],
                    (urljoin(asset_url, sm.group(1)) if sm else None))

        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = [ex.submit(grab_asset, au) for au in asset_urls if au not in seen_assets]
            for au in asset_urls:
                seen_assets.add(au)
            extra_maps = []
            for fut in as_completed(futs):
                res = fut.result()
                if not res:
                    continue
                adest, asize, asset_url, atrunc, map_url = res
                saved.append(adest)
                print(f"  {C.ORANGE1}asset{C.RESET}  {C.BOLD}{clean(asset_url):<60}{C.RESET} "
                      f"{C.GREY}{asize:>8} bytes{C.RESET}"
                      f"{trunc_note({'truncated': atrunc})}")
                if map_url and map_url not in seen_assets:
                    extra_maps.append(map_url)
            for map_url in extra_maps:
                seen_assets.add(map_url)
                mu = urlsplit(map_url)
                if mu.scheme not in ("http", "https") or (mu.hostname != host and not args.all_hosts):
                    continue
                mr, mparts = fetch(map_url)
                if not mr["error"] and mr["status"] == 200:
                    mdest = save_asset(args.output, host, mparts.path, mr["body"])
                    if mdest is None:
                        continue
                    saved.append(mdest)
                    print(f"  {C.ORANGE2}map{C.RESET}    {C.BOLD}{clean(map_url):<60}{C.RESET} "
                          f"{C.GREY}{mr['size']:>8} bytes{C.RESET}{trunc_note(mr)} "
                          f"{C.CYAN}(source map — may expose original source){C.RESET}")

        if depth < args.depth:
            for href in PAGE_LINK_RE.findall(text):
                if NON_PAGE_EXT.search(href.split("?", 1)[0]):
                    continue
                nxt = urljoin(url, href)
                nparts = urlsplit(nxt)
                if nparts.hostname != host:
                    continue
                if nparts.scheme not in ("http", "https"):
                    continue
                nxt = urlunsplit((nparts.scheme, nparts.netloc, nparts.path, "", ""))
                if nxt not in seen_pages:
                    queue.append((nxt, depth + 1))

        if args.delay:
            time.sleep(args.delay)

    dt = time.time() - t0
    print(f"\n{C.GREY}{len(saved)} file(s) saved from {len(seen_pages)} page(s) "
          f"in {dt:.1f}s, under {os.path.join(args.output, host)}/{C.RESET}")
    return 0, saved


# ----------------------------------------------------------------------------
# Port mode — bare host/IP: find web + source-control services worth
# pointing the other two actions at.
# ----------------------------------------------------------------------------
DEFAULT_PORTS = {
    21: "ftp", 22: "ssh/git-ssh", 80: "http", 443: "https",
    2222: "ssh-alt", 3000: "gitea/dev-http", 3690: "svn",
    8000: "http-dev", 8080: "http-alt", 8443: "https-alt",
    8888: "http-dev", 9000: "http-dev", 9418: "git-daemon",
    10022: "ssh-alt",
}


class PortSpecError(ValueError):
    pass


def parse_port_spec(spec):
    ports = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            lo_s, _, hi_s = chunk.partition("-")
            if not (lo_s.strip().isdigit() and hi_s.strip().isdigit()):
                raise PortSpecError(f"invalid port range: {chunk!r}")
            lo, hi = int(lo_s), int(hi_s)
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        else:
            if not chunk.isdigit():
                raise PortSpecError(f"invalid port: {chunk!r}")
            ports.add(int(chunk))
    if not ports:
        raise PortSpecError("empty port specification")
    return sorted(p for p in ports if 0 < p <= 65535)


def tcp_probe(host, port, timeout, grab_banner):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            banner = ""
            if grab_banner:
                try:
                    s.settimeout(min(timeout, 1.5))
                    data = s.recv(128)
                    banner = clean(data.decode("utf-8", "replace").strip())
                except Exception:
                    pass
            return {"port": port, "open": True, "banner": banner}
    except Exception:
        return {"port": port, "open": False, "banner": ""}


def resolve(target):
    try:
        infos = socket.getaddrinfo(target, None)
        return infos[0][4][0]
    except socket.gaierror:
        return None


def mode_port(args):
    target = args.target
    # A bare "host:port" is a common typo in this mode (the flag for that is
    # -p) — a literal IPv6 address also contains colons, so only strip one
    # when there's exactly one and the tail is all digits.
    if target.count(":") == 1:
        host_part, _, port_part = target.partition(":")
        if port_part.isdigit():
            target = host_part
    ip = resolve(target)
    if not ip:
        print(f"{C.RED}✗ {args.target} — could not resolve{C.RESET}")
        return 1
    header = target if target == ip else f"{target} ({ip})"

    if args.ports:
        try:
            custom = parse_port_spec(args.ports)
        except PortSpecError as exc:
            print(f"{C.RED}✗ -p/--ports: {exc} (expected e.g. '1-1000' or "
                  f"'22,80,443,8000-8100'){C.RESET}")
            return 1
        ports = {p: DEFAULT_PORTS.get(p, "?") for p in custom}
    else:
        ports = dict(DEFAULT_PORTS)

    print(f"{C.GREY}Probing {len(ports)} "
          f"{'custom-range' if args.ports else 'common web/source-control'} "
          f"ports on {header} (timeout {args.timeout}s, {args.workers} "
          f"workers)…{C.RESET}\n")

    open_ports = []
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(tcp_probe, ip, p, args.timeout, True): p for p in ports}
        for fut in as_completed(futs):
            r = fut.result()
            if r["open"]:
                open_ports.append(r)

    web_ports = []
    for r in sorted(open_ports, key=lambda x: x["port"]):
        role = ports.get(r["port"], "?")
        extra = f"  {C.GREY}{r['banner']}{C.RESET}" if r["banner"] else ""
        print(f"  {C.GREEN}{r['port']:<6}open  {C.WHITE1}{role:<14}{C.RESET}{extra}")
        if role.startswith(("http", "https")):
            scheme = "https" if "https" in role else "http"
            web_ports.append((scheme, r["port"]))

    dt = time.time() - t0
    print(f"\n{C.GREY}{len(open_ports)} open port(s) out of {len(ports)} "
          f"probed in {dt:.1f}s.{C.RESET}")
    for scheme, p in web_ports:
        suffix = "" if (scheme, p) in (("http", 80), ("https", 443)) else f":{p}"
        print(f"{C.CYAN}→ try: codack.py {scheme}://{header.split(' ')[0]}{suffix} "
              f"-m both{C.RESET}")
    if not open_ports:
        if args.ports:
            print(f"{C.GREY}Nothing open in that range.{C.RESET}")
        else:
            print(f"{C.GREY}Nothing open in this list — try -p for a custom "
                  f"port range.{C.RESET}")
    return 0


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------
def guess_mode(target):
    if target.startswith(("http://", "https://")) or "/" in target:
        return "both"
    return "port"


def split_target(target):
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    parts = urlsplit(target)
    scheme = parts.scheme
    host = parts.hostname
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if not path.endswith("/"):
        path = path.rsplit("/", 1)[0] + "/" if "/" in path else "/"
    return scheme, host, port, path


def main():
    ap = argparse.ArgumentParser(
        description="Codack — website/host source-exposure scanner & asset "
                    "mirror (authorized use only).")
    ap.add_argument("target", help="URL (web target) or bare host/IP (port scan)")
    ap.add_argument("-m", "--mode", choices=["auto", "leak", "mirror", "both", "port"],
                     default="auto",
                     help="force an action, or auto-detect from the target (default)")
    ap.add_argument("-t", "--timeout", type=float, default=4.0,
                     help="per-request/connection timeout seconds (default 4)")
    ap.add_argument("-w", "--workers", type=int, default=16,
                     help="concurrent requests (default 16)")
    ap.add_argument("-k", "--insecure", action="store_true", help="don't verify TLS certificates")
    ap.add_argument("-v", "--verbose", action="store_true", help="also print errors/skips")
    ap.add_argument("--no-color", action="store_true", help="disable colors")

    mirror = ap.add_argument_group("mirror mode")
    mirror.add_argument("-o", "--output", default="./codack-out",
                         help="output directory (default ./codack-out)")
    mirror.add_argument("-d", "--depth", type=int, default=1,
                         help="link-following depth from the start page (default 1)")
    mirror.add_argument("--max-pages", type=int, default=25,
                         help="max HTML pages to fetch (default 25)")
    mirror.add_argument("--delay", type=float, default=0.3,
                         help="seconds to sleep between page fetches (default 0.3)")
    mirror.add_argument("--all-hosts", action="store_true",
                         help="also download CSS/JS hosted on other domains (CDNs); "
                              "default only saves same-host assets")
    mirror.add_argument("--ignore-robots", action="store_true",
                         help="don't honor robots.txt (default: honor it)")
    mirror.add_argument("--max-file-size", type=int, default=20_000_000,
                         help="max bytes read per page/asset (default 20000000 "
                              "= 20MB; larger files are saved truncated with a warning)")

    port = ap.add_argument_group("port mode")
    port.add_argument("-p", "--ports", help="custom port range/list, e.g. 1-1000 "
                                             "or 22,80,443,8000-8100 (default: a "
                                             "built-in list of common web/"
                                             "source-control ports)")

    args = ap.parse_args()

    if args.workers < 1:
        ap.error("-w/--workers must be at least 1")
    if args.timeout <= 0:
        ap.error("-t/--timeout must be greater than 0")
    if args.max_file_size < 1:
        ap.error("--max-file-size must be at least 1")

    if args.no_color or not sys.stdout.isatty():
        C.strip()

    try:
        sys.stdout.reconfigure(line_buffering=True)
    except Exception:
        pass

    print_banner()
    print(f"{C.GREY}Authorized use only — scan/mirror only hosts/sites you own "
          f"or have permission to test.{C.RESET}\n")

    mode = args.mode
    if mode == "auto":
        mode = guess_mode(args.target)

    if mode == "port":
        return mode_port(args)

    scheme, host, port, base_path = split_target(args.target)
    if not host:
        print(f"{C.RED}✗ could not parse target as a URL: {args.target}{C.RESET}")
        return 1

    rc = 0
    if mode in ("leak", "both"):
        code, _ = mode_leak(args, scheme, host, port, base_path)
        rc = rc or code
        if mode == "both":
            print()
    if mode in ("mirror", "both"):
        code, _ = mode_mirror(args, scheme, host, port, base_path)
        rc = rc or code
    return rc


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print(f"\n{C.RED}Interrupted.{C.RESET}")
        sys.exit(130)
