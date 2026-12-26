# Changelog

## Unreleased

- Added standalone, multi-protocol HTTP 402 (`Payment Required`) library gated by role (`server`, `client`), protocol (`x402`, `l402`, `mpp`, `cashu`), and adapter (`mcp`, `axum`, `reqwest`) feature flags:
  - `core`: multi-value `HeaderMap`, `RequestSnapshot` (`http:1` `description_hash`, RFC 9530 `Content-Digest`, TLS enforcement), `Amount`/`Unit`/`Network`/`PaymentTerms`, `Redacted<T>`, constant-time HMAC/comparison helpers, and BOLT11 signature/binding inspection.
  - `protocols`: pluggable `ChallengeIssuer`/`CredentialVerifier`/`ChallengeParser`/`PaymentExecutor` abstractions with full support for **x402** (v2 + optional v1 compat, `lnbtc`, `FacilitatorClient`, always-emitted `PAYMENT-RESPONSE`), **L402** (macaroons with client-side caveat attenuation, `LSAT` client compat), **MPP** (`draft-httpauth-payment-01`, `Accept-Payment`, JCS RFC 8785, HMAC-bound `id`, RFC 9457 Problem Details), and **Cashu** (NUT-24, NUT-18 `creqA`, NUT-26 `creqB`, `cashuB` v4 tokens, NUT-10 P2PK lock hardening, per-proof and order-independent `ReplayStore` double-spend protection).
  - `server`: `PaymentServer` with authz-before-settlement `extract_credential`, simultaneous multi-protocol `402` challenges, deterministic dispatch, shared one-shot Lightning invoices, cross-protocol `ReplayStore` + `InMemoryReplayStore`, `Idempotency-Key` support, `McpPaymentGate` (`Mandatory` `402` vs. non-blocking `OptionalTip` with inline & post-call tip redemption, `initialize`/`tools/list` bypass, and redacted structured `tracing`), and optional `axum` + `metrics` (Prometheus `/metrics` exposition) helpers.
  - `client`: `PaymentClient` with rail selection, fail-closed `SpendingPolicy`, pluggable wallet traits, and optional `reqwest` `PayingHttpClient` (bounded single retry).
  - `mcp`: transport-neutral MCP JSON-RPC payment codecs for x402 and MPP (`-32042`, `_meta`).

## 0.4.0

- Added `x402_lightning`: tool calls paid in bitcoin over Lightning with x402 v2's `exact` scheme on `lnbtc`, on testnet3 or mainnet. The server's side (`Seller`) checks proofs by itself, and the agent's side (`quote`) checks a demand before it is paid. `phoenixd` makes the invoices. Both features are on by default.

## 0.3.1

- A new README. No change to the code.

## 0.3.0

- Added `x402`: optional USDC per-call pricing (x402 v2 MCP transport).
- Added `oauth`: framework-agnostic OAuth 2.1 authorization server core (RFC 9728, 8414, 7591 DCR, PKCE S256, rotating refresh tokens, revocation) with pluggable `Store` / `MemoryStore` and AES-256-GCM sealed JSON tokens.
- Added `bots`: bot detection, `429` redirect message/JSON, `Link` header, and `robots.txt` helpers.
- Shared `accepts()` between `payment` and `x402` so each compiles without the other.

## 0.2.0

- Added `payment`: free calls up to a daily limit that you set, or no limit, then a Lightning payment. `btcpay` makes the invoices with a BTCPay Server. Both features are on by default.

## 0.1.0

- First version: `identity`, `http` and `guard`.
