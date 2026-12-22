# Usage

```text
python main.py [options] URL
```

`URL` is required unless `--check-proxy` is used. Run `python main.py -h` for the
built-in help.

## Options

### Request

| Flag | Default | Description |
|---|---|---|
| `-X`, `--method` | `POST` | HTTP method |
| `-d`, `--data` | | Body as a string; `@path` reads from a file |
| `--data-file` | | Body from a file |
| `--json` | | Body plus `Content-Type: application/json` |
| `--content-type` | form encoded | Override the content type |
| `-H`, `--header` | | Extra header, repeatable; overrides browser defaults |
| `--api-mode` | off | XHR-style `Accept`, `Sec-Fetch-*` and `X-Requested-With` headers |
| `-ua`, `--user-agent` | Chrome 83 | Replace the user agent and its client hints |
| `--resolve-redirect` | off | Follow redirects with a GET first, then send to the final URL |

### Network

| Flag | Default | Description |
|---|---|---|
| `-p`, `--proxy` | environment | `http`, `https`, `socks4` or `socks5` proxy URL |
| `--proxy-auth` | | `USER:PASS`; overrides credentials in the URL |
| `--check-proxy` | | Test the proxy, report the exit IP and exit |
| `--disable-http2` | | Disable HTTP/2 |
| `--disable-http3` | | Disable HTTP/3 (QUIC) |

### Browser and solving

| Flag | Default | Description |
|---|---|---|
| `-t`, `--timeout` | `90` | Solve budget in seconds |
| `--headed` | | Show the browser window |
| `--keep-open` | on | Wait for Enter before closing (see `KEEP_OPEN`) |
| `--humanize` | off | Randomize the pause between solve attempts |
| `--browser-path` | autodetect | Path to the Chrome/Chromium binary |
| `--no-sandbox` | off | Disable the sandbox (containers, root) |

### Output

| Flag | Default | Description |
|---|---|---|
| `-f`, `--file` | | Add the result to a JSON file |
| `--max-entries` | `10` | Entries kept per cookie domain, `0` = unlimited |
| `-ac`, `--all-cookies` | off | Put all cookies into the curl command |
| `-v`, `--verbose` | off | Debug logging |

### Constants in `main.py`

| Name | Default | Meaning |
|---|---|---|
| `HEADLESS` | `True` | `False` always shows the window |
| `KEEP_OPEN` | `True` | Wait for Enter at the end when run in a terminal |
| `CHALLENGE_GRACE` | `15.0` | Seconds to wait for a challenge to appear |
| `CHALLENGE_POLL` | `1.0` | Seconds between checks |

## Request bodies

```sh
# Form encoded
python main.py -d 'q=test&page=1' https://target.example/search

# JSON
python main.py --json '{"q":"x","page":1}' https://target.example/api/search

# From a file
python main.py --data-file payload.json \
    --content-type application/json https://target.example/upload
```

`GET` and `HEAD` send no body. Don't set `Content-Length`; Chrome calculates it.

## Proxies

```sh
python main.py -p http://user:pass@proxy.example:8080 --check-proxy
python main.py -p http://proxy.example:8080 --proxy-auth user:pass -d 'x=1' URL
```

Without `-p`, the tool uses `$HTTPS_PROXY`, then `$HTTP_PROXY`. Pass `-p` if you
need a predictable exit IP.

Chrome does not support username/password authentication for SOCKS proxies; use an
HTTP(S) proxy if credentials are required. Proxies that intercept TLS need their CA
installed in the browser profile.

## Output files

| File | Written when | Location |
|---|---|---|
| `-f` file | a cookie was obtained | as given |
| `body.bin` | a cookie was obtained and a body was sent | next to the `-f` file, else current directory |
| `cf_result.html` | a cookie was obtained | current directory |
| `cf_failure.html` | blocked, unsolved or no challenge | current directory |

> [!CAUTION]
> These files and the log can contain live session cookies, the request body and
> your extra headers (including any `Authorization` value). Don't commit or share
> them.

JSON format:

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

## Reusing the cookie

Cloudflare binds `cf_clearance` to the client that obtained it. Keep all three
identical:

| Property | Meaning |
|---|---|
| Exit IP | Same proxy, or same direct IP |
| User agent | Exact same string |
| TLS fingerprint | Same kind of client |

The printed curl command reads `@body.bin`, so run it from the directory that holds
that file. Plain curl has a different TLS fingerprint than Chrome and may be
challenged again.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Cookie obtained, or proxy check passed |
| `1` | No cookie: blocked, no challenge, unsolved, navigation or browser failure |
| `2` | Invalid command line or proxy URL |
| `130` | Interrupted with Ctrl-C |
