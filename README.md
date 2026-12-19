# paymos-dev/paymos

Zero-dependency [MoonBit](https://www.moonbitlang.com) SDK and webhook verifier for [Paymos](https://paymos.io) — published on [mooncakes.io](https://mooncakes.io/docs/paymos-dev/paymos) and documented at [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks).

`paymos-dev/paymos` uses only `moonbitlang/core` (zero external dependencies, zero C bindings) and implements the complete Paymos Merchant API v1 cryptographic, validation, catalog, payload, and RFC 9457 error contract:

- **Pure MoonBit Cryptography:** RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, lowercase hex encoding, non-short-circuiting constant-time byte equality, and RFC 3986 percent-encoding.
- **Canonical Merchant API v1 Request Signing:** `Authorization: HMAC-SHA256 {api_key}:{base64_hmac}` + `X-Request-Timestamp: {unix}`, RFC 3986 encode-before-sort query canonicalization, empty-body `""` hashing (never `sha256("")`), single locked API host (`https://api.paymos.io`), and route-vs-role/environment enforcement on raw and percent-decoded lowercase paths (refusing `/v1/time`, requiring `rk_*` on `/v1/balances*`, `/v1/withdrawals*`, and `/v1/sandbox/withdrawals*`, requiring `pk_*` on `/v1/invoices*`, `/v1/payment-channels*`, `/v1/payment-channel-deposits*`, and `/v1/refunds*`, requiring `*_test_*` on `/v1/sandbox/*`, and rejecting `wgt_*` and mismatched `live`/`test` secrets).
- **Constant-Time Webhook Verification:** Strict `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`, `t > 0`) parsing, primary + optional rotated previous `whsec_*` verification across all `(secret, v1)` pairs with zero early exit, replay window enforcement (`0..=86400`s), RFC 9110 header name validation rejecting aliases and duplicate headers, and canonical envelope decoding.
- **Strict Hosted Checkout URL Validation:** Accepts only `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` while blocking userinfo, ports, trailing dots, `?`, `#`, `%`, `..`, backslashes, control characters, and embedded key prefixes (including `wgt_`).
- **Canonical Catalog & Request Payload Builders:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2dp) strictly separated from gold-backed `XAUT` (6dp), 13 mainnet deposit networks vs. 11 Payment Channel and withdrawal networks (`NEAR` and `SUI` deposit-only), 45 ISO 4217 fiat currencies with exact minor units, 9 `InvoiceStatus` values, 18 `WebhookEventType` values, and validated `CreateInvoiceRequest`, `CancelInvoiceRequest`, `CreatePaymentChannelRequest`, and `CreateRefundRequest` builders.
- **RFC 9457 `ProblemDetails` & Fail-Closed `O(N)` Secret Redaction:** Parses flat and multi-error `ProblemDetails` envelopes and redacts raw and multi-encoded secrets, auth headers, and webhook signatures before safely truncating without splitting `[REDACTED]` or UTF-8/UTF-16 sequences.

---

## Installation

Add `paymos-dev/paymos` from [mooncakes.io](https://mooncakes.io/docs/paymos-dev/paymos):

```bash
moon add paymos-dev/paymos
```

Then import it in your package's `moon.pkg`:

```moonbit
import {
  "paymos-dev/paymos",
}
```

---

## Quickstart

### 1. Signing Merchant API v1 Requests (`https://api.paymos.io`)

Both Production (`pk_live_*` / `rk_live_*` + `sk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*` + `sk_test_*`) share the single locked host `https://api.paymos.io`:

```moonbit
fn sign_create_invoice(
  api_key : String,
  api_secret : String,
  timestamp_unix : Int64,
) -> Array[(String, String)] raise {
  let creds = @paymos.ApiCredentials::new(api_key, api_secret)
  let body = @paymos.CreateInvoiceRequest::new(
    "prj_1",
    "47.00",
    "USD",
    "order-42",
  ).to_json_string()
  let signed = @paymos.sign_request(
    creds,
    "POST",
    "/v1/invoices",
    "",
    body,
    timestamp_unix,
  )
  signed.auth_headers()
}
```

- Use Payment keys (`pk_live_*` / `pk_test_*`) for `/v1/invoices*`, `/v1/payment-channels*`, `/v1/payment-channel-deposits*`, and `/v1/refunds*`.
- Use Payout keys (`rk_live_*` / `rk_test_*`) for `/v1/balances*`, `/v1/withdrawals*`, and `/v1/sandbox/withdrawals*`.
- Keep `GET /v1/time` unsigned using `@paymos.unsigned_time_request_headers()` and `@paymos.parse_server_time(raw_json)`.

### 2. Verifying Incoming `X-Webhook-Signature` Webhooks

Verify the unmodified raw HTTP request body bytes before parsing JSON or fulfilling an order:

```moonbit
fn verify_incoming_webhook(
  headers : Array[(String, String)],
  raw_body : Bytes,
  now_unix : Int64,
) -> @paymos.WebhookEvent raise {
  let verifier = @paymos.WebhookVerifier::new("whsec_live_primary")
    .with_previous_secret("whsec_live_previous")
    .with_tolerance_seconds(300L)
  verifier.parse_webhook_headers_strict(headers, raw_body, now_unix)
}
```

### 3. Validating Hosted Checkout URLs & Request Payloads

```moonbit
fn validate_and_build() -> (String, String, String) raise {
  let checkout = @paymos.validate_checkout_url(
    "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
  )
  let cancel_json = @paymos.CancelInvoiceRequest::new(
    "Order cancelled by customer",
  ).to_json_string()
  let channel_json = @paymos.CreatePaymentChannelRequest::new(
    "prj_1",
    "customer-42",
  ).to_json_string()
  (checkout.url, cancel_json, channel_json)
}
```

### 4. Parsing RFC 9457 `ProblemDetails` & Redacting Diagnostics

```moonbit
fn handle_error_body(raw_error_json : String, status : Int32) -> @paymos.ProblemDetails {
  @paymos.ProblemDetails::parse(raw_error_json, status, max_len=512)
}
```

---

## Paymos Platform Overview

- **Custody & Balances:** Custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger). No reserves, no rolling reserves, and no forced asset conversion.
- **Supported Assets:** **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI` — 2 invoice decimal places) and **gold-backed `XAUT`** (6 invoice decimal places).
- **Supported Networks:** **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`); **11 Payment Channel and withdrawal networks** (`NEAR` and `SUI` are deposit-only).
- **Fiat Pricing Currencies:** **45 ISO 4217 currencies** (`JPY`, `KRW`, `VND`, `CLP` at 0 decimals; `BHD`, `KWD` at 3 decimals; 39 currencies at 2 decimals).
- **Pricing:** 1.0% standard incoming processing fee per settled incoming transfer (reduced down to 0.3% on request for high-volume merchants); 0% Paymos withdrawal commission (disclosed subsidised network fee only).
- **Onboarding:** Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.

---

## Documentation & Links

- [Paymos Homepage](https://paymos.io)
- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs & Wire Contract](https://paymos.io/docs/server-sdks)
- [Webhooks](https://paymos.io/docs/webhooks) & [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)
- [GitHub Repository](https://github.com/Paymos-labs/moonbit-paymos)
- [Changelog](https://github.com/Paymos-labs/moonbit-paymos/blob/main/CHANGELOG.md)
- [Security Policy](https://github.com/Paymos-labs/moonbit-paymos/blob/main/SECURITY.md)

---

## License

MIT License — Copyright (c) 2026 Paymos Labs. See [LICENSE](https://github.com/Paymos-labs/moonbit-paymos/blob/main/LICENSE).
