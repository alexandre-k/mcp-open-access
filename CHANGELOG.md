# Changelog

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
