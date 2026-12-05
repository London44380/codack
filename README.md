# Codack

Website/host source-exposure scanner & asset mirror. Stdlib-only Python 3,
no external dependencies.

> **Authorized use only.** Only target hosts/sites you own or have written
> permission to test. Unauthorized scanning is illegal in many
> jurisdictions. Respects `robots.txt` by default.

![demo](docs/demo.gif)

*Recorded against a local, fully fabricated demo target (fake site + fake
TCP listeners on `127.0.0.1`) — never a real external host. See
`docs/make_demo.py` to re-record it yourself.*

## What it does

Complements [SecretFind](https://forgejo.london.li/London088/SecretFind): beyond
sensitive-file checks, it mirrors the served site (HTML/CSS/JS, source maps) and
flags browsable `.git`/`.svn`/`.hg` repositories without ever dumping them.

Three complementary actions, picked automatically from the target or forced
with `-m`:

- **`leak`** — probes a built-in list of well-known source-leak paths
  (`.git/HEAD`, `.env`, `composer.json`, `backup.zip`, ...) and reports
  which ones a site actually serves. It **never dumps a repository
  automatically** — it only flags that one is exposed so you can fix it;
  recovering the exposed files is a deliberate follow-up, not something
  this tool does for you.
- **`mirror`** — crawls a site (same host, bounded depth/pages) and
  downloads the HTML pages plus the CSS/JS files they reference, i.e. the
  source actually served to a browser — not a vulnerability. Also detects
  and saves JS/CSS source maps when present (a `.map` file can expose the
  original, unminified source).
- **`port`** — for a bare host/IP (no URL), probes common web and
  source-control-service ports (`http`/`https`, git-daemon, svn, gitea...)
  so you know where to point the other two actions.

`both` (the default when the target looks like a URL) runs `leak` then
`mirror`.

## Requirements

Python 3.8+, stdlib only.

## Usage

```sh
# Run leak scan + mirror against a site (default for a URL target)
./codack.py https://example.com/

# Leak scan only
./codack.py https://example.com/ -m leak

# Mirror only, deeper crawl, into a custom output directory
./codack.py https://example.com/ -m mirror -d 2 --max-pages 100 -o ./out

# Bare host/IP: port scan for web + source-control services
./codack.py 192.0.2.10 -m port

# Same, but over a custom port range instead of the built-in list
./codack.py 192.0.2.10 -m port -p 1-65535
```

## Options

```
positional arguments:
  target                URL (web target) or bare host/IP (port scan)

options:
  -h, --help            show this help message and exit
  -m {auto,leak,mirror,both,port}, --mode {auto,leak,mirror,both,port}
                        force an action, or auto-detect from the target (default)
  -t TIMEOUT, --timeout TIMEOUT
                        per-request/connection timeout seconds (default 4)
  -w WORKERS, --workers WORKERS
                        concurrent requests (default 16)
  -k, --insecure        don't verify TLS certificates
  -v, --verbose         also print errors/skips
  --no-color            disable colors

mirror mode:
  -o OUTPUT, --output OUTPUT
                        output directory (default ./codack-out)
  -d DEPTH, --depth DEPTH
                        link-following depth from the start page (default 1)
  --max-pages MAX_PAGES
                        max HTML pages to fetch (default 25)
  --delay DELAY         seconds to sleep between page fetches (default 0.3)
  --all-hosts           also download CSS/JS hosted on other domains (CDNs);
                        default only saves same-host assets
  --ignore-robots       don't honor robots.txt (default: honor it)
  --max-file-size MAX_FILE_SIZE
                        max bytes read per page/asset (default 20000000 = 20MB;
                        larger files are saved truncated with a warning)

port mode:
  -p PORTS, --ports PORTS
                        custom port range/list, e.g. 1-1000 or 22,80,443,8000-8100
                        (default: a built-in list of common web/source-control ports)
```

## Output layout (mirror mode)

Saved files are written under `<output>/<host>/`, mirroring the site's URL
paths — e.g. `https://example.com/css/style.css` lands at
`<output>/example.com/css/style.css`. With `--all-hosts`, assets pulled from
other domains (CDNs) get their own `<output>/<their-host>/...` folder.

## Notes

- Leak-mode results are heuristics — a soft-404 page returning `200` for
  everything is filtered out automatically by comparing against a random
  nonexistent path, but always verify a hit manually.
- `-k`/`--insecure` disables TLS certificate verification. Only use it
  against your own hosts with a self-signed certificate, never on a network
  you don't fully trust.
- `--all-hosts` follows links into other domains referenced by the page
  (typically CDNs) — only enable it if you're fine mirroring third-party
  content too.

## License

All rights reserved. © 2026 London088. Source is published for review and
transparency; no license to use, copy, modify or redistribute is granted.
