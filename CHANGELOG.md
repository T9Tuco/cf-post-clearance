# Changelog

## Build 21

### Added
- WAF block detection with error code and Ray ID
- Redirect warning and `--resolve-redirect`
- `--max-entries` (default 10 per domain)
- `body.bin` is written for the printed curl command
- `--api-mode`, `--keep-open`, `cf_result.html`

### Changed
- Default solve timeout is 90 seconds
- With HTTP 200 the page is not scanned for challenges; otherwise once per second
- The result file is replaced atomically

### Fixed
- Ctrl-C ends cleanly with exit code 130
- `--browser-path` was ignored
- Interception was re-enabled for all requests after being released

## Build 13

- First public-ready version: POST navigation, proxy support, MIT license
