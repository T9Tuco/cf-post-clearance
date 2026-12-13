# cf-post-clearance

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Obtain a Cloudflare `cf_clearance` cookie from endpoints that only answer to **POST**.

A rewrite of [Xewdy444/CF-Clearance-Scraper](https://github.com/Xewdy444/CF-Clearance-Scraper). The upstream project navigates with GET. This version issues the document request as a real POST with a configurable body, optionally through an HTTP or SOCKS proxy.

> [!IMPORTANT]
> Use this tool only against systems you own or are explicitly authorized to test.
> Automating past bot protection may violate a site's terms of service or the law.
> For your own zones, a WAF skip rule or Cloudflare's Turnstile test keys are
> often the simpler way to run automated tests.

## Contents

- [How it works](#how-it-works)
- [Install](#install)
- [Quick start](#quick-start)
- [Options](#options)
- [Request bodies](#request-bodies)
- [Proxies](#proxies)
- [Output and reuse](#output-and-reuse)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [Internals](#internals)
- [Differences from upstream](#differences-from-upstream)
- [Credits and license](#credits-and-license)

## How it works

1. Starts Chrome/Chromium under CDP control.
2. Applies a user agent and matching client hints to every frame.
3. Navigates to the target URL with your method and body.
4. If a challenge appears, hands it to zendriver's solver and waits for the cookie.
5. Prints the cookie, user agent, response status and a matching curl command.

It does **not** parse the response, retry requests or rotate proxies.

### Cookie binding

Cloudflare binds `cf_clearance` to the client that obtained it. To reuse the cookie,
all three of these must stay identical:

| Property        | Meaning                        |
|-----------------|--------------------------------|
| Exit IP         | Same proxy, or same direct IP  |
| User agent      | Exact same string              |
| TLS fingerprint | Same kind of client            |

## Install

**Requirements:** Python 3.10+, Google Chrome or Chromium

```sh
git clone https://github.com/T9Tuco/cf-post-clearance.git
cd cf-post-clearance

python -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Verify the installation:

```sh
.venv/bin/python -c "import zendriver; print('ok')"
.venv/bin/python main.py -h
```

> Always use the interpreter inside the virtual environment. On PEP 668 systems
> (e.g. Arch), a bare `pip install` fails with `externally-managed-environment`.

### Docker

The image ships with Chromium, so only Docker is needed:

```sh
git clone https://github.com/T9Tuco/cf-post-clearance.git
cd cf-post-clearance

docker build -t cf-post-clearance .
docker run --rm cf-post-clearance -X GET https://sergiodemo.com/security/challenge/legacy-challenge
```

To keep the result file, mount a directory:
`docker run --rm -v "$PWD/output:/output" cf-post-clearance -f /output/out.json <URL>`

## Quick start

Check the pipeline against a public demo page:

```sh
.venv/bin/python main.py -X GET https://sergiodemo.com/security/challenge/legacy-challenge
```

POST a JSON body through a proxy and save the result:

```sh
.venv/bin/python main.py \
    -p http://user:pass@proxy.example:8080 \
    --json '{"q":"test"}' \
    -f out.json \
    https://target.example/api/search
```

### Reading the output

```text
[14:58:17] [INFO] cf-post-clearance build 13
[14:58:17] [INFO] Launching headless browser...
[14:58:17] [INFO] Proxy: http://proxy.example:8080 (with auth)
[14:58:17] [INFO] POST https://target.example/api/search (12 byte body)...
[14:58:17] [INFO] Solving Cloudflare challenge [Interactive]...
[14:58:31] [INFO] Document response status: HTTP 403
[14:58:31] [INFO] cf_clearance: CoJ6-kK8x...
[14:58:31] [INFO] User agent: Mozilla/5.0 (Windows NT 10.0; ) ...
[14:58:31] [INFO] curl -X POST ...
```

- **HTTP 403** is usually the challenge response itself. Judge success by the cookie.
- **No `Solving` line** means no challenge was detected.
- **No `Proxy` line** means no proxy was used.

## Options

`URL` is the only positional argument. It is required unless `--check-proxy` is used.

### Request

| Flag                 | Description                                        |
|----------------------|----------------------------------------------------|
| `-X`, `--method`     | HTTP method (default: `POST`)                      |
| `-d`, `--data`       | Body as a string; `@path` reads from a file        |
| `--data-file`        | Body from a file                                   |
| `--json`             | Body plus `Content-Type: application/json`         |
| `--content-type`     | Override the content type                          |
| `-H`, `--header`     | Extra header, repeatable                           |
| `-ua`, `--user-agent`| Replace the built-in user agent and its hints      |

### Network

| Flag              | Description                                           |
|-------------------|-------------------------------------------------------|
| `-p`, `--proxy`   | `http`, `https`, `socks4` or `socks5` proxy URL       |
| `--proxy-auth`    | `USER:PASS`; overrides credentials in the URL         |
| `--check-proxy`   | Test the proxy, report the exit IP and exit           |
| `--disable-http2` | Disable HTTP/2                                        |
| `--disable-http3` | Disable HTTP/3 (QUIC)                                 |

### Browser and solving

| Flag              | Description                                           |
|-------------------|-------------------------------------------------------|
| `-t`, `--timeout` | Solve budget in seconds (default: 60)                 |
| `--headed`        | Show the browser window                               |
| `--humanize`      | Jittered retry pacing and mouse path variation        |
| `--browser-path`  | Path to the Chrome/Chromium binary                    |
| `--no-sandbox`    | Disable the sandbox (containers, root)                |

### Output

| Flag                  | Description                                   |
|-----------------------|-----------------------------------------------|
| `-f`, `--file`        | Append results to a JSON file                 |
| `-ac`, `--all-cookies`| Include all cookies in the curl command       |
| `-v`, `--verbose`     | CDP-level logging                             |

## Request bodies

```sh
# Form encoded
.venv/bin/python main.py -d 'q=test&page=1' https://target.example/search

# JSON
.venv/bin/python main.py --json '{"q":"x","page":1}' https://target.example/api/search

# From a file
.venv/bin/python main.py --data-file payload.json \
    --content-type application/json https://target.example/upload
```

`GET` and `HEAD` send no body. Don't set `Content-Length`; Chrome calculates it.

## Proxies

Without `-p`, the tool falls back to `$HTTPS_PROXY`, then `$HTTP_PROXY`.
Pass `-p` explicitly if you need a predictable exit IP.

Check a proxy before using it:

```sh
.venv/bin/python main.py -p http://user:pass@proxy.example:8080 --check-proxy
```

Chrome does not support username/password authentication for SOCKS proxies.
Use an HTTP(S) proxy if credentials are required.

Proxies that intercept TLS need their CA installed in the browser profile.

### Local test with tinyproxy

```sh
sudo pacman -S tinyproxy
# /etc/tinyproxy/tinyproxy.conf:
#   Port 8080
#   Allow 127.0.0.1
#   BasicAuth user pass
sudo systemctl start tinyproxy

.venv/bin/python main.py -p http://127.0.0.1:8080 --proxy-auth user:pass \
    -d 'x=1' https://sergiodemo.com/security/challenge/legacy-challenge
```

## Output and reuse

> [!CAUTION]
> The result file and the log contain live session cookies, and the file also stores
> the request body and your extra headers (including any `Authorization` value).
> Don't commit or share them.

With `-f`, results are grouped by cookie domain:

```json
{
  ".target.example": [
    {
      "unix_timestamp": 1797944400,
      "timestamp": "2026-12-22T14:00:00+01:00",
      "cf_clearance": "...",
      "cookies": [],
      "user_agent": "Mozilla/5.0 (Windows NT 10.0; ) ...",
      "proxy": "http://proxy.example:8080",
      "request": {
        "method": "POST",
        "url": "https://target.example/api/search",
        "content_type": "application/json",
        "body": "{\"q\":\"test\"}",
        "headers": {}
      }
    }
  ]
}
```

Reuse requires the same [cookie binding](#cookie-binding). The printed curl command
references `@body.bin`, which is **not** written automatically. Save the body to that
file or replace the reference with the literal body. Note that plain curl has a
different TLS fingerprint than Chrome and may be challenged again.

## Troubleshooting

On failure, the page is saved to `cf_failure.html`. Check it first.

| Symptom | Cause | Fix |
|---|---|---|
| `externally-managed-environment` | PEP 668 system Python | Use the venv |
| `ModuleNotFoundError: zendriver` | Dependencies not in the venv | `.venv/bin/python -m pip install -r requirements.txt` |
| `Could not determine browser executable` | Chrome not found | Set `--browser-path` |
| Browser exits immediately as root | Sandbox | `--no-sandbox` |
| No challenge and no cookie | Not behind Cloudflare, or page not loaded | Check URL and proxy |
| `Failed to obtain a cf_clearance cookie` | Solve budget exhausted | Raise `-t`, retry with `--headed` |
| Cookie issued, later requests get 403 | Binding mismatch | Compare IP, user agent and client |
| `Invalid state for continueInterceptedRequest` | Stale request IDs after redirects | Harmless |

## Limitations

- One target per invocation; no batching or cookie cache.
- The default user agent is from 2020 (Chrome 83) and doesn't match the feature
  set of a current Chromium.
- Interactive challenges depend on zendriver's solver and may break when
  Cloudflare changes its widget.

## Internals

| Concern | Mechanism |
|---|---|
| POST navigation | `Page.navigate`, paused in the CDP `Fetch` domain, resumed via `Fetch.continueRequest` with method, base64 body and headers |
| Interception scope | Target document only; released after navigation |
| User agent | `Network.setUserAgentOverride` per target, including out-of-process iframes |
| Challenge | zendriver's `Tab.verify_cf()` |
| Response status | `Network.responseReceived` for the target document |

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
