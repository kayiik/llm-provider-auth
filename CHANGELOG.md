# Changelog

All notable changes to `llm-provider-auth` are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Fixed

- Releases are now published by a tag-triggered workflow instead of by
  hand: it validates the tag (strict semver, main head or a resumable
  staged draft, not retracted, newer than the latest published
  release, CHANGELOG section present), runs CI, then stages and
  publishes the release with the CHANGELOG section as notes. CI also
  runs semantic workflow-wiring checks with self-tests against the
  pre-fix shapes from the family release failures. No library
  behaviour change.


## [0.0.3] - 2026-12-11

### Fixed

- `browseroauth`: authorize and token URLs must now use `https`; plain `http`
  is accepted only for a loopback host, matching `gcp.checkTokenURI`. A
  caller-supplied `http://` endpoint previously accepted cleartext token,
  authorize and refresh requests.
- `browseroauth`: the default HTTP client no longer follows redirects, so a
  token request body (authorization code, client secret, refresh token) is
  never replayed to a redirect target. A redirect now fails the request with
  an `EndpointError` with code `redirect`. This mirrors
  `gcp.TokenCache`'s `refuseRedirect`.
- Fixed a reachable standard-library vulnerability reported by
  `govulncheck`: GO-2026-6859 (HTTP/1 server crash due to a MaxBytesReader
  header race in `net/http`), present in Go 1.27.3 and fixed in Go 1.27.4,
  reachable through `gcp.TokenCache.exchange` and
  `browseroauth.Config.tokenRequest`.

### Changed

- CI now uses Go 1.27.5 (bumped from 1.27.3 through 1.27.4 in this
  change; Go 1.27.3 landed on `main` after the `v0.0.2` tag in commit
  `58526a7`, 2026-11-02). The 1.27.5 bump (#5) fixes four reachable
  standard-library vulnerabilities reported by `govulncheck` under
  Go 1.27.4 (GO-2026-7038, GO-2026-7049, GO-2026-7051, GO-2026-7052).

## [0.0.2] - 2026-11-02

Tag `v0.0.2` points at commit `5db8a5b` (2026-10-22); the GitHub release was
published 2026-11-02.

### Changed

- Clarified credential refresh guarantees and usage in the README
  (`tokenstore` refresh/revocation semantics).

## [0.0.1] - 2026-10-09

### Added

- Initial release: `gcp` service-account JWT RS256 token minter with
  per-credential `TokenCache`, `browseroauth` storage-neutral OAuth
  authorization-code flow (PKCE S256, state, exchange, refresh), `tokenstore`
  storage contract with `Coordinator` and in-memory reference store, and root
  `auth` token primitives.

## Retracted versions

- `v1.0.1` and `v1.0.2` were tagged by mistake while the repository was set
  up; `v0.0.1` is the first release. Both versions are retracted in `go.mod`
  (`retract [v1.0.1, v1.0.2]`), so the Go toolchain refuses to select them.
- The `v1.0.1` tag no longer exists on GitHub (it pointed at the initial
  commit `7ec738d`); it remains in the Go module proxy cache, which is
  permanent, so deleting tags cannot remove it from the proxy.
- The `v1.0.2` tag still exists on GitHub, pointing at the retract commit
  `c9b94f2`. It is deliberately left in place: no dependent requires it (the
  in-family consumers `llm-gateway`, `llmgw-core` and `llmgw-extension` all
  pin `v0.0.2`), the retract directive already blocks its use, and deleting
  the tag would not remove it from the Go module proxy cache.
