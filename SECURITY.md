# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `paymos-dev/paymos` (`moonbit-paymos`), please report it privately to **security@paymos.io** instead of opening a public GitHub issue.

Include:
- Package version and MoonBit target (`wasm-gc`, `wasm`, `js`, or `native`)
- Minimal reproduction steps
- Potential security impact

We acknowledge security reports within 2 business days and coordinate disclosure with the reporter.

## Credential & Integration Security Guardrails

- **Keep server credentials strictly server-side:** Paymos API keys (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`), API signing secrets (`sk_live_*`, `sk_test_*`), and webhook signing secrets (`whsec_*`) must never be embedded in browser-facing WebAssembly or JavaScript bundles.
- **Separate Payment and Payout keys:** Use Payment keys (`pk_*`) only for `/v1/invoices*`, `/v1/payment-channels*`, `/v1/payment-channel-deposits*`, and `/v1/refunds*`. Use Payout keys (`rk_*`) only for `/v1/balances*`, `/v1/withdrawals*`, and `/v1/sandbox/withdrawals*`. Public widget keys (`wgt_*`) are rejected for Merchant API signing.
- **Keep `/v1/time` unsigned:** Never attach `Authorization` or `X-Request-Timestamp` headers to `GET /v1/time`.
- **Single locked API host:** Both Production (`*_live_*`) and Sandbox (`*_test_*`) use `https://api.paymos.io`.
- **Verify webhooks over exact raw bytes:** Verify `X-Webhook-Signature` against the unmodified raw HTTP request body before parsing JSON or fulfilling orders. Do not accept non-canonical signature header aliases.
- **Validate Hosted Checkout URLs:** Only redirect payers to allowlisted `https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}` URLs.
- **Redact before logging or truncating:** Use `redact_secrets` / `redact_and_truncate` and RFC 9457 `ProblemDetails::parse` so secrets and signatures are never echoed in logs or error envelopes.
