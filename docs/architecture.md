# Architecture

Everything lives in `main.py`.

## Flow

1. Start Chrome/Chromium under CDP control through zendriver.
2. Apply the user agent and matching client hints to every target, iframes included.
3. Intercept the document request and continue it with the chosen method, body and
   headers.
4. Classify the result: cookie, WAF block, challenge or neither.
5. For a challenge, call zendriver's `verify_cf()` until the cookie appears or the
   time budget runs out.
6. Print the cookie and curl command, store the result.

## Mechanisms

| Concern | Mechanism |
|---|---|
| POST navigation | `Page.navigate`, paused in the CDP `Fetch` domain, resumed via `Fetch.continueRequest` with method, base64 body and headers |
| Interception scope | Target document only; released after navigation |
| User agent | `Network.setUserAgentOverride` per target through a patched `Connection._prepare_headless` |
| Proxy authentication | `Fetch.authRequired` answered with `continueWithAuth` |
| Redirects | `Network.requestWillBeSent` with `redirectResponse` |
| Response status | `Network.responseReceived` for the target document |
| Block detection | Page title, error code and Ray ID; pages with challenge data are excluded |

## Notes on zendriver

- zendriver enables the CDP domain of every registered event handler along with the
  next command. For `Fetch` that means without a pattern, so the tool's own
  `Fetch.enable` has to come afterwards, and the handler is removed before `Fetch`
  is disabled. Otherwise every request would be intercepted again.
- With an authenticated proxy, interception stays active so that later 407
  responses can be answered.
- `zendriver` is pinned in `requirements.txt` because of these internals. Test the
  proxy and POST paths before upgrading.
