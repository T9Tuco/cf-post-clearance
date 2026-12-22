# Troubleshooting

Run with `-v` for details and check `cf_failure.html`.

## Blocked by a WAF rule

```text
[ERROR] Blocked by a Cloudflare WAF rule, this is not a solvable challenge. Error code: 1020, Ray ID: 8f3a2b1c9d0e1f23
```

The site refused the request. There is nothing to click, so the tool stops at once.
If it is your zone, look up the Ray ID under Security Events. Otherwise ask the
site owner for access.

## Redirect dropped the body

```text
[WARNING] Redirect (HTTP 302) from ... to ... The request became a GET and the body was dropped. Try --resolve-redirect.
```

After 301, 302 or 303 a browser repeats the request as GET without a body. A cookie
may still be issued, but the endpoint never got your data. Use the final URL
directly or pass `--resolve-redirect`. That option follows the redirects of a GET,
so it can't find redirects that only happen for POST.

## Common errors

| Symptom | Cause | Fix |
|---|---|---|
| `externally-managed-environment` | PEP 668 system Python | Use the venv |
| `ModuleNotFoundError: zendriver` | Dependencies not in the venv | `.venv/bin/python -m pip install -r requirements.txt` |
| Browser executable not found | Chrome not installed or not detected | Set `--browser-path` |
| Browser exits immediately as root | Sandbox | `--no-sandbox` |
| `No Cloudflare challenge on the page` | The status is the endpoint's own answer | Check URL, method, body and proxy |
| `Failed to obtain a cf_clearance cookie` | Solve budget exhausted | Raise `-t`, retry with `--headed` |
| `Browser session failed` | The browser closed or crashed | Run again with `-v` |
| Cookie issued, later requests get 403 | Binding mismatch | Compare IP, user agent and client |
| Program seems to hang at the end | Waiting for Enter | Press Enter, or set `KEEP_OPEN = False` |

## "Page after clearance" still shows "Just a moment..."

The page is read as soon as the cookie exists, which can be before the browser has
reloaded. It does not mean the cookie is missing.
