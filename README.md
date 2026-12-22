# cf-post-clearance

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Obtain a Cloudflare `cf_clearance` cookie from endpoints that only answer to **POST**.

A rewrite of [Xewdy444/CF-Clearance-Scraper](https://github.com/Xewdy444/CF-Clearance-Scraper).
The upstream project navigates with GET. This version issues the document request as
a real POST with a configurable body, optionally through a proxy.

> [!IMPORTANT]
> Use this tool only against systems you own or are explicitly authorized to test.
> Automating past bot protection may violate a site's terms of service or the law.
> For your own zones, a WAF skip rule or Cloudflare's Turnstile test keys are
> often the simpler way to run automated tests.

## Features

- POST (or any method) as a top-level navigation, with body and extra headers
- HTTP(S) proxies with authentication, plus a `--check-proxy` self-test
- Tells a solvable challenge apart from a WAF block and reports code and Ray ID
- Warns when a redirect drops the POST body; `--resolve-redirect` avoids it
- Prints a matching `curl` command and stores results as JSON
- Clean Ctrl-C (exit code 130)

## Install

**Requirements:** Python 3.10+, Google Chrome or Chromium

```sh
git clone https://github.com/T9Tuco/cf-post-clearance.git
cd cf-post-clearance

python -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

### Docker

The image ships with Chromium:

```sh
docker build -t cf-post-clearance .
docker run --rm cf-post-clearance https://sergiodemo.com/security/challenge/legacy-challenge
```

To keep the results, mount a directory:

```sh
docker run --rm -v "$PWD/output:/output" cf-post-clearance -f /output/out.json <URL>
```

## Quick start

```sh
.venv/bin/python main.py -d 'x=1' -f out.json \
    https://sergiodemo.com/security/challenge/legacy-challenge
```

```text
[INFO] cf-post-clearance build 21
[INFO] Launching headless browser...
[INFO] POST https://sergiodemo.com/security/challenge/legacy-challenge (3 byte body)...
[INFO] Document response status: HTTP 403
[INFO] Solving Cloudflare challenge [Interactive]...
[INFO] cf_clearance: CoJ6-kK8x...
[INFO] User agent: Mozilla/5.0 (Windows NT 10.0; ) ...
[INFO] curl -X POST ...
```

HTTP 403 here is the challenge response itself. Judge success by the cookie.

In a terminal the tool waits for **Enter** before it exits (`KEEP_OPEN` in `main.py`).
Without a terminal (scripts, CI, Docker without `-it`) it exits right away.

## Documentation

| Document | Contents |
|---|---|
| [Usage](docs/usage.md) | All options, request bodies, proxies, output files, exit codes |
| [Troubleshooting](docs/troubleshooting.md) | Blocks, redirects, common errors |
| [Architecture](docs/architecture.md) | How the POST navigation and solving work |
| [Changelog](CHANGELOG.md) | What changed |

## Limitations

- One target per invocation; no batching or cookie cache.
- The default user agent is from 2020 (Chrome 83) and doesn't match the feature
  set of a current Chromium. Override it with `-ua`.
- Interactive challenges depend on zendriver's solver and may break when
  Cloudflare changes its widget.

## Differences from upstream

| | [CF-Clearance-Scraper](https://github.com/Xewdy444/CF-Clearance-Scraper) | cf-post-clearance |
|---|---|---|
| Navigation | GET | POST (or any method) with body and extra headers |
| Proxy check | no | `--check-proxy` |
| curl command | yes | yes |
| Wget / aria2 commands | yes | no |

If the endpoint you work with answers to GET, use the upstream project.

## Credits and license

- [Xewdy444/CF-Clearance-Scraper](https://github.com/Xewdy444/CF-Clearance-Scraper) by Xewdy: the original project this is rewritten from
- [cdpdriver/zendriver](https://github.com/cdpdriver/zendriver): CDP driver and Cloudflare helper

Released under the [MIT License](LICENSE).
