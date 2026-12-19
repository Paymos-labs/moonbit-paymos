///|
/// Comprehensive cryptographic, canonical catalog, request signing, webhook
/// verification, checkout allowlist, payload builder, and fail-closed redaction tests.

///|
fn[T] auth_err(f : () -> T raise @paymos.AuthError) -> @paymos.AuthError? {
  try {
    ignore(f())
    None
  } catch {
    e => Some(e)
  }
}

///|
fn[T] webhook_err(
  f : () -> T raise @paymos.WebhookError,
) -> @paymos.WebhookError? {
  try {
    ignore(f())
    None
  } catch {
    e => Some(e)
  }
}

///|
fn[T] checkout_err(
  f : () -> T raise @paymos.CheckoutError,
) -> @paymos.CheckoutError? {
  try {
    ignore(f())
    None
  } catch {
    e => Some(e)
  }
}

///|
fn[T] payload_err(
  f : () -> T raise @paymos.PayloadError,
) -> @paymos.PayloadError? {
  try {
    ignore(f())
    None
  } catch {
    e => Some(e)
  }
}

///|
test "crypto: SHA-256 block boundaries, RFC 4231 HMAC-SHA256, Base64, CT eq, RFC 3986" {
  assert_eq(
    @paymos.sha256_hex(@utf8.encode("")),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  )
  assert_eq(
    @paymos.sha256_hex(@utf8.encode("abc")),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  )
  assert_eq(
    @paymos.sha256_hex(
      @utf8.encode("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
    ),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  )
  assert_eq(
    @paymos.sha256_hex(Bytes::make(55, b'a')),
    "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
  )
  assert_eq(
    @paymos.sha256_hex(Bytes::make(64, b'a')),
    "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
  )
  assert_eq(
    @paymos.sha256_hex(Bytes::make(128, b'a')),
    "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e",
  )
  assert_eq(@paymos.sha256_body_hash(@utf8.encode("")), "")

  // RFC 4231 Test Case 6 (131-byte key > SHA-256 block size)
  let long_key = Bytes::make(131, b'\xaa')
  let msg = @utf8.encode(
    "Test Using Larger Than Block-Size Key - Hash Key First",
  )
  assert_eq(
    @paymos.hmac_sha256_hex(long_key, msg),
    "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
  )

  assert_eq(@paymos.base64_encode(@utf8.encode("")), "")
  assert_eq(@paymos.base64_encode(@utf8.encode("f")), "Zg==")
  assert_eq(@paymos.base64_encode(@utf8.encode("fo")), "Zm8=")
  assert_eq(@paymos.base64_encode(@utf8.encode("foo")), "Zm9v")
  assert_eq(@paymos.base64_encode(@utf8.encode("foobar")), "Zm9vYmFy")

  assert_true(@paymos.constant_time_eq_str("abcdef", "abcdef"))
  assert_false(@paymos.constant_time_eq_str("abcdef", "abcdeg"))
  assert_false(@paymos.constant_time_eq_str("abcdef", "abcde"))

  assert_eq(@paymos.rfc3986_encode("prj/a"), "prj%2Fa")
  assert_eq(@paymos.rfc3986_encode("AZaz09-._~"), "AZaz09-._~")
  assert_eq(@paymos.rfc3986_encode("a b+c"), "a%20b%2Bc")
}

///|
test "canon: assets, networks, 45 ISO 4217 fiats, 9 statuses, 18 webhook events" {
  assert_eq(@paymos.api_base_url, "https://api.paymos.io")
  assert_eq(@paymos.standard_processing_fee_percent, "1.0%")
  assert_eq(@paymos.stablecoins(), ["USDT", "USDC", "USD1", "DAI"])
  assert_eq(@paymos.gold_backed_assets(), ["XAUT"])
  assert_eq(@paymos.crypto_assets().length(), 5)

  for sc in @paymos.stablecoins() {
    assert_true(@paymos.is_stablecoin(sc))
    assert_false(@paymos.is_gold_backed_asset(sc))
    assert_eq(@paymos.asset_decimals(sc), Some(2))
  }
  let gold = "XAUT"
  assert_false(@paymos.is_stablecoin(gold))
  assert_true(@paymos.is_gold_backed_asset(gold))
  assert_eq(@paymos.asset_decimals(gold), Some(6))

  assert_eq(@paymos.deposit_networks().length(), 13)
  assert_eq(@paymos.payment_channel_networks().length(), 11)
  assert_eq(@paymos.withdrawal_networks().length(), 11)
  assert_eq(@paymos.deposit_only_networks(), ["NEAR", "SUI"])
  assert_eq(@paymos.networks().length(), 13)

  for net in @paymos.deposit_networks() {
    assert_true(@paymos.is_deposit_network(net))
  }
  for net in ["NEAR", "SUI"] {
    assert_true(@paymos.is_deposit_only_network(net))
    assert_false(@paymos.is_payment_channel_network(net))
    assert_false(@paymos.is_withdrawal_network(net))
  }
  for net in @paymos.withdrawal_networks() {
    assert_true(@paymos.is_withdrawal_network(net))
    assert_true(@paymos.is_payment_channel_network(net))
    assert_false(@paymos.is_deposit_only_network(net))
  }

  let fiats = @paymos.fiat_currencies()
  assert_eq(fiats.length(), 45)
  let seen : Map[String, Bool] = Map([])
  let zero_dp : Array[String] = []
  let three_dp : Array[String] = []
  let mut two_dp_count = 0
  for f in fiats {
    assert_false(seen.contains(f.code))
    seen.set(f.code, true)
    if f.minor_units == 0 {
      zero_dp.push(f.code)
    } else if f.minor_units == 3 {
      three_dp.push(f.code)
    } else if f.minor_units == 2 {
      two_dp_count = two_dp_count + 1
    } else {
      fail("unexpected minor_units")
    }
  }
  assert_eq(zero_dp, ["JPY", "KRW", "VND", "CLP"])
  assert_eq(three_dp, ["BHD", "KWD"])
  assert_eq(two_dp_count, 39)
  assert_eq(@paymos.fiat_minor_units("USD"), Some(2))
  assert_eq(@paymos.fiat_minor_units("JPY"), Some(0))
  assert_eq(@paymos.fiat_minor_units("KWD"), Some(3))

  let statuses = @paymos.InvoiceStatus::all()
  assert_eq(statuses.length(), 9)
  let mut final_count = 0
  for st in statuses {
    if st.is_final() {
      final_count = final_count + 1
    }
    assert_eq(@paymos.InvoiceStatus::from_wire(st.to_wire()), Some(st))
  }
  assert_eq(final_count, 5)

  let events = @paymos.WebhookEventType::all()
  assert_eq(events.length(), 18)
  let mut inv_n = 0
  let mut wdr_n = 0
  let mut pc_n = 0
  for ev in events {
    let wire = ev.to_wire()
    if wire.has_prefix("invoice.") {
      inv_n = inv_n + 1
    } else if wire.has_prefix("withdrawal.") {
      wdr_n = wdr_n + 1
    } else if wire.has_prefix("payment_channel.") {
      pc_n = pc_n + 1
    }
    assert_eq(@paymos.WebhookEventType::from_wire(wire), Some(ev))
  }
  assert_eq((inv_n, wdr_n, pc_n), (9, 6, 3))
}

///|
test "auth: credential pairing, wgt_ rejection, raw+percent-decoded route checks, /v1/time" {
  let live_sec = "sk_live_" + "sec"
  let pk_live = @paymos.ApiCredentials::new("pk_live_abc", live_sec)
  assert_eq(pk_live.role(), @paymos.KeyRole::Payment)
  assert_eq(pk_live.environment(), @paymos.KeyEnvironment::Live)

  let pk_test = @paymos.ApiCredentials::new("pk_test_abc", "sk_test_sec")
  assert_eq(pk_test.role(), @paymos.KeyRole::Payment)
  assert_eq(pk_test.environment(), @paymos.KeyEnvironment::Test)

  let rk_live = @paymos.ApiCredentials::new("rk_live_abc", live_sec)
  assert_eq(rk_live.role(), @paymos.KeyRole::Payout)
  assert_eq(rk_live.environment(), @paymos.KeyEnvironment::Live)

  let rk_test = @paymos.ApiCredentials::new("rk_test_abc", "sk_test_sec")
  assert_eq(rk_test.role(), @paymos.KeyRole::Payout)
  assert_eq(rk_test.environment(), @paymos.KeyEnvironment::Test)

  // Show and Debug outputs NEVER leak raw credentials.
  let shown = Show::to_string(pk_live)
  assert_false(shown.contains("pk_live_abc"))
  assert_false(shown.contains(live_sec))
  assert_true(shown.contains(@paymos.redacted))
  let dbg = Debug::to_repr(pk_live).to_string()
  assert_false(dbg.contains("pk_live_abc"))
  assert_false(dbg.contains(live_sec))
  assert_true(dbg.contains(@paymos.redacted))

  // Mismatched environments rejected.
  assert_eq(
    auth_err(() => @paymos.ApiCredentials::new("pk_live_abc", "sk_test_sec")),
    Some(@paymos.AuthError::EnvironmentMismatch),
  )
  assert_eq(
    auth_err(() => @paymos.ApiCredentials::new("rk_test_abc", live_sec)),
    Some(@paymos.AuthError::EnvironmentMismatch),
  )

  // wgt_* widget keys and bad prefixes rejected.
  assert_true(
    auth_err(() => @paymos.ApiCredentials::new("wgt_public_123", live_sec))
    is Some(_),
  )
  assert_true(
    auth_err(() => @paymos.ApiCredentials::new("xx_live_abc", live_sec))
    is Some(_),
  )
  assert_true(
    auth_err(() => @paymos.ApiCredentials::new("PK_LIVE_abc", live_sec))
    is Some(_),
  )
  assert_true(
    auth_err(() => @paymos.ApiCredentials::new("pk_live_", live_sec)) is Some(_),
  )
  assert_true(
    auth_err(() => @paymos.ApiCredentials::new("pk_live_abc", "sk_live_"))
    is Some(_),
  )

  // /v1/balances and percent-decoded /v1/%62alances require rk_* (Payout key).
  assert_eq(
    auth_err(() => {
      @paymos.sign_request(pk_live, "GET", "/v1/balances", "", "", 1700000000L)
    }),
    Some(
      @paymos.AuthError::InvalidKeyRole(
        expected=@paymos.KeyRole::Payout,
        actual=@paymos.KeyRole::Payment,
      ),
    ),
  )
  assert_eq(
    auth_err(() => {
      @paymos.sign_request(
        pk_live, "GET", "/v1/%62alances", "", "", 1700000000L,
      )
    }),
    Some(
      @paymos.AuthError::InvalidKeyRole(
        expected=@paymos.KeyRole::Payout,
        actual=@paymos.KeyRole::Payment,
      ),
    ),
  )
  let bal_ok = @paymos.sign_request(
    rk_live, "GET", "/v1/balances", "", "", 1700000000L,
  )
  assert_true(bal_ok.authorization.has_prefix("HMAC-SHA256 rk_live_abc:"))

  // /v1/withdrawals* and /v1/sandbox/withdrawals* require rk_* (and test for sandbox).
  assert_true(
    auth_err(() => {
      @paymos.sign_request(
        pk_test, "POST", "/v1/sandbox/withdrawals", "", "{}", 1700000000L,
      )
    })
    is Some(@paymos.AuthError::InvalidKeyRole(_)),
  )
  assert_eq(
    auth_err(() => {
      @paymos.sign_request(
        rk_live, "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", "",
        "{}", 1700000000L,
      )
    }),
    Some(@paymos.AuthError::SandboxRequiresTestKey),
  )
  assert_true(
    auth_err(() => {
      @paymos.sign_request(
        rk_test, "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", "",
        "{}", 1700000000L,
      )
    })
    is None,
  )

  // /v1/invoices*, /v1/payment-channels*, /v1/refunds* require pk_*.
  for
    pay_path in [
      "/v1/invoices", "/v1/payment-channels", "/v1/refunds", "/v1/%69nvoices",
    ] {
    assert_true(
      auth_err(() => {
        @paymos.sign_request(rk_live, "GET", pay_path, "", "", 1700000000L)
      })
      is Some(@paymos.AuthError::InvalidKeyRole(_)),
    )
  }

  // /v1/sandbox/* (raw & percent-encoded) requires *_test_*.
  assert_eq(
    auth_err(() => {
      @paymos.sign_request(
        pk_live, "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", "", "{}",
        1700000000L,
      )
    }),
    Some(@paymos.AuthError::SandboxRequiresTestKey),
  )
  assert_eq(
    auth_err(() => {
      @paymos.sign_request(
        pk_live, "POST", "/v1/%73andbox/invoices/inv_1/simulate-payment", "", "{}",
        1700000000L,
      )
    }),
    Some(@paymos.AuthError::SandboxRequiresTestKey),
  )
  assert_true(
    auth_err(() => {
      @paymos.sign_request(
        pk_test, "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", "", "{}",
        1700000000L,
      )
    })
    is None,
  )

  // /v1/time refused regardless of method, casing, or percent-encoding.
  for time_path in ["/v1/time", "/V1/TIME", "/v1/%74ime"] {
    assert_eq(
      auth_err(() => {
        @paymos.sign_request(pk_test, "GET", time_path, "", "", 1700000000L)
      }),
      Some(@paymos.AuthError::UnsignedEndpointViolation),
    )
  }
  assert_eq(
    auth_err(() => {
      @paymos.sign_request(pk_test, "POST", "/v1/time", "", "", 1700000000L)
    }),
    Some(@paymos.AuthError::UnsignedEndpointViolation),
  )

  // Traversal and non-canonical paths rejected.
  for
    bad_path in [
      "/v1/invoices/../balances", "/v1/./invoices", "/v1//invoices", "/v1/invoices/%2e%2e/balances",
      "/v1/invoices%2f1", "/v1/balances/", "/v2/invoices", "/health", "/v1", "/v1/",
    ] {
    assert_true(
      auth_err(() => {
        @paymos.sign_request(pk_test, "GET", bad_path, "", "", 1700000000L)
      })
      is Some(@paymos.AuthError::InvalidPath(_)),
    )
  }

  // Timestamp bounds.
  assert_true(
    auth_err(() => {
      @paymos.sign_request(pk_test, "GET", "/v1/invoices", "", "", 0L)
    })
    is Some(@paymos.AuthError::InvalidTimestamp(_)),
  )
  assert_true(
    auth_err(() => {
      @paymos.sign_request(
        pk_test,
        "GET",
        "/v1/invoices",
        "",
        "",
        @paymos.max_request_timestamp_seconds + 1L,
      )
    })
    is Some(@paymos.AuthError::InvalidTimestamp(_)),
  )
  assert_true(
    auth_err(() => {
      @paymos.sign_request(
        pk_test, "GET", "/v1/invoices", "", "", @paymos.max_request_timestamp_seconds,
      )
    })
    is None,
  )

  // RFC 3986 encode BEFORE sort: "a%20" < "a%2F" < "a-".
  assert_eq(
    @paymos.build_canonical_query([("k", "a-"), ("k", "a/"), ("k", "a ")]),
    "?k=a%20&k=a%2F&k=a-",
  )

  // Unsigned /v1/time headers & server_time bounds.
  for pair in @paymos.unsigned_time_request_headers() {
    let lower_k = @paymos.ascii_to_lower(pair.0)
    assert_false(lower_k == "authorization")
    assert_false(lower_k == "x-request-timestamp")
  }
  assert_eq(
    @paymos.parse_server_time("{\"server_time\":1700000000}"),
    1700000000L,
  )
  assert_eq(
    @paymos.parse_server_time("{\"server_time\":1}"),
    @paymos.min_server_time_seconds,
  )
  assert_eq(
    @paymos.parse_server_time("{\"server_time\":4102444800}"),
    @paymos.max_server_time_seconds,
  )
  assert_true(
    auth_err(() => @paymos.parse_server_time("{\"server_time\":0}")) is Some(_),
  )
  assert_true(
    auth_err(() => @paymos.parse_server_time("{\"server_time\":-5}")) is Some(_),
  )
  assert_true(
    auth_err(() => @paymos.parse_server_time("{\"server_time\":4102444801}"))
    is Some(_),
  )
  assert_true(
    auth_err(() => @paymos.parse_server_time("{\"server_time\":\"1700000000\"}"))
    is Some(_),
  )
  assert_true(
    auth_err(() => @paymos.parse_server_time("{\"server_time\":1700000000.5}"))
    is Some(_),
  )
  assert_true(auth_err(() => @paymos.parse_server_time("{}")) is Some(_))
}

///|
test "webhook: rotation, replay bounds, RFC 9110 header validation, forbidden aliases" {
  let primary = "whsec_primary_key_v2"
  let previous = "whsec_rotated_key_v1"
  let body = @utf8.encode(
    "{\"event_id\":\"evt_rot\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_rot\"}}",
  )
  let verifier = @paymos.WebhookVerifier::new(primary)
    .with_previous_secret(previous)
    .with_tolerance_seconds(300L)

  // Show and Debug redact secrets.
  let vshown = Show::to_string(verifier)
  assert_false(vshown.contains(primary))
  assert_false(vshown.contains(previous))
  assert_true(vshown.contains(@paymos.redacted))
  let vdbg = Debug::to_repr(verifier).to_string()
  assert_false(vdbg.contains(primary))
  assert_false(vdbg.contains(previous))
  assert_true(vdbg.contains(@paymos.redacted))

  // Rotated previous secret accepted.
  let prev_hdr = @paymos.build_webhook_signature_header(
    previous, 1700000000L, body,
  )
  let res = verifier.verify_at(prev_hdr, body, 1700000120L)
  assert_true(res.matched_previous_secret)
  assert_eq(res.skew_seconds, 120L)

  // Dual-v1 header matches primary.
  let dual_hdr = @paymos.build_webhook_signature_header(
    primary,
    1700000000L,
    body,
    secondary_secret=Some(previous),
  )
  let res_dual = verifier.verify_at(dual_hdr, body, 1700000000L)
  assert_false(res_dual.matched_previous_secret)
  assert_eq(res_dual.signature_count, 2)

  // Replay tolerance bounds 0..=86400.
  assert_true(
    webhook_err(() => {
      @paymos.WebhookVerifier::new(primary).with_tolerance_seconds(0L)
    })
    is None,
  )
  assert_true(
    webhook_err(() => {
      @paymos.WebhookVerifier::new(primary).with_tolerance_seconds(
        @paymos.max_tolerance_seconds,
      )
    })
    is None,
  )
  assert_true(
    webhook_err(() => {
      @paymos.WebhookVerifier::new(primary).with_tolerance_seconds(
        @paymos.max_tolerance_seconds + 1L,
      )
    })
    is Some(_),
  )
  assert_true(
    webhook_err(() => verifier.verify_at(prev_hdr, body, 1700000301L))
    is Some(@paymos.WebhookError::TimestampOutsideTolerance(_)),
  )

  // Malformed headers rejected.
  assert_true(
    webhook_err(() => {
      @paymos.parse_signature_header(
        "t=0,v1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      )
    })
    is Some(_),
  )
  assert_true(
    webhook_err(() => {
      @paymos.parse_signature_header(
        "t=-1,v1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      )
    })
    is Some(_),
  )
  assert_true(
    webhook_err(() => {
      @paymos.parse_signature_header(
        "t=1700000000,v1=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      )
    })
    is Some(_),
  )
  assert_true(
    webhook_err(() => {
      @paymos.parse_signature_header(
        "t=1700000000,t=1700000000,v1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      )
    })
    is Some(_),
  )

  // RFC 9110 header name validation.
  assert_true(@paymos.is_valid_rfc9110_header_name("X-Webhook-Signature"))
  assert_true(@paymos.is_valid_rfc9110_header_name("X-Custom_Header.1"))
  assert_false(@paymos.is_valid_rfc9110_header_name(""))
  assert_false(@paymos.is_valid_rfc9110_header_name("X-Webhook Signature"))
  assert_false(@paymos.is_valid_rfc9110_header_name("X-Webhook-Signature:"))
  assert_false(@paymos.is_valid_rfc9110_header_name("X-Bad\r\nHeader"))

  // Rejects non-canonical alias (constructed dynamically so forbidden header never appears literally).
  let forbidden_alias = "X-" + "Paymos" + "-Signature"
  assert_true(
    webhook_err(() => {
      @paymos.extract_webhook_signature_header([(forbidden_alias, prev_hdr)])
    })
    is Some(@paymos.WebhookError::ForbiddenHeaderAlias(_)),
  )
  // Rejects invalid RFC 9110 header name in map.
  assert_true(
    webhook_err(() => {
      @paymos.extract_webhook_signature_header([
        ("Bad Header", "1"),
        ("X-Webhook-Signature", prev_hdr),
      ])
    })
    is Some(@paymos.WebhookError::InvalidHeaderName(_)),
  )
  // Rejects duplicate X-Webhook-Signature headers.
  assert_true(
    webhook_err(() => {
      @paymos.extract_webhook_signature_header([
        ("X-Webhook-Signature", prev_hdr),
        ("x-webhook-signature", dual_hdr),
      ])
    })
    is Some(@paymos.WebhookError::MalformedHeader(_)),
  )
  // Accepts single canonical header case-insensitively.
  assert_eq(
    @paymos.extract_webhook_signature_header([("x-webhook-signature", prev_hdr)]),
    prev_hdr,
  )
  assert_true(
    webhook_err(() => {
      verifier.parse_webhook_headers_strict(
        [("x-webhook-signature", prev_hdr)],
        body,
        1700000000L,
      )
    })
    is None,
  )

  // Rejects control characters inside event_id.
  let ctrl_body = @utf8.encode(
    "{\"event_id\":\"evt_\\u000a123\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\"}}",
  )
  let ctrl_hdr = @paymos.build_webhook_signature_header(
    primary, 1700000000L, ctrl_body,
  )
  assert_true(
    webhook_err(() => {
      verifier.parse_webhook_event(ctrl_hdr, ctrl_body, 1700000000L)
    })
    is Some(@paymos.WebhookError::InvalidPayload(_)),
  )
}

///|
test "checkout URL allowlist and bypass matrix" {
  assert_eq(
    @paymos.build_checkout_url("inv_74BPZFhr9qy9Uz2fbRkdJX"),
    "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
  )
  assert_eq(
    @paymos.build_short_checkout_url("inv_prod_1"),
    "https://pay.paymos.io/i/inv_prod_1",
  )
  assert_eq(@paymos.validate_invoice_id("inv_1234"), "inv_1234")
  assert_eq(
    @paymos.validate_api_base_url("https://api.paymos.io"),
    @paymos.api_base_url,
  )

  let upper = @paymos.validate_checkout_url(
    "https://CHECKOUT.PAYMOS.IO/invoice/inv_1234",
  )
  assert_eq(upper.url, "https://checkout.paymos.io/invoice/inv_1234")

  let sk_prefix_url = "https://checkout.paymos.io/invoice/" +
    "sk_live_" +
    "sec1"
  let rejected_urls = [
    "", "http://checkout.paymos.io/invoice/inv_1234", "HTTPS://checkout.paymos.io/invoice/inv_1234",
    "javascript:alert(1)", "data:text/html,<script>alert(1)</script>", "https://checkout.paymos.io/invoice/inv_1234?redirect=https://evil.example",
    "https://checkout.paymos.io/invoice/inv_1234#frag", "https://checkout.paymos.io/invoice/inv_1234%2fextra",
    "https://checkout.paymos.io/invoice/inv_12..34", "https://checkout.paymos.io/../invoice/inv_1234",
    "https://checkout.paymos.io:443/invoice/inv_1234", "https://pay.paymos.io:443/i/inv_1234",
    "https://checkout.paymos.io./invoice/inv_1234", "https://pay.paymos.io./i/inv_1234",
    "https://user:pass@checkout.paymos.io/invoice/inv_1234", "https://checkout.paymos.io@evil.example/invoice/inv_1234",
    "https://evil.paymos.io/invoice/inv_1234", "https://checkout.paymos.io.evil.example/invoice/inv_1234",
    "https://checkout.paymos.io/i/inv_1234", "https://pay.paymos.io/invoice/inv_1234",
    "https://checkout.paymos.io/invoice/inv_1234/", "https://checkout.paymos.io/invoice/inv_1234/extra",
    "https://checkout.paymos.io/invoice/abc", "https://checkout.paymos.io/invoice/wgt_public123",
    sk_prefix_url, "https://checkout.paymos.io/invoice/inv_1234\n", "https://checkout.paymos.io\\invoice\\inv_1234",
  ]
  for bad in rejected_urls {
    assert_true(
      checkout_err(() => @paymos.validate_checkout_url(bad)) is Some(_),
    )
  }

  let root_domain_url = "https://" + "paymos.io/invoice/inv_1234"
  assert_true(
    checkout_err(() => @paymos.validate_checkout_url(root_domain_url))
    is Some(@paymos.CheckoutError::DisallowedHost(_)),
  )
  assert_eq(
    checkout_err(() => @paymos.validate_invoice_id("wgt_abc123")),
    Some(@paymos.CheckoutError::EmbeddedSecret),
  )
  assert_true(
    checkout_err(() => {
      @paymos.validate_api_base_url("https://api.paymos.io:443")
    })
    is Some(_),
  )
  assert_true(
    checkout_err(() => @paymos.validate_api_base_url("https://api.paymos.io."))
    is Some(_),
  )
  assert_true(
    checkout_err(() => @paymos.validate_api_base_url("https://api.paymos.io/v1"))
    is Some(_),
  )
}

///|
test "payload builders: CreateInvoiceRequest, CancelInvoiceRequest, CreatePaymentChannelRequest" {
  // Fiat with network forbidden.
  assert_true(
    payload_err(() => {
      @paymos.CreateInvoiceRequest::new(
        "prj_1",
        "10.00",
        "USD",
        "ord-1",
        network=Some("TRC20"),
      ).to_json_string()
    })
    is Some(_),
  )
  // 0dp currency rejects decimals; 3dp currency accepts 3 decimals; XAUT accepts 6 decimals.
  assert_true(
    payload_err(() => {
      @paymos.CreateInvoiceRequest::new("prj_1", "1000.5", "JPY", "ord-jpy").to_json_string()
    })
    is Some(_),
  )
  assert_true(
    payload_err(() => {
      @paymos.CreateInvoiceRequest::new("prj_1", "1000", "JPY", "ord-jpy").to_json_string()
    })
    is None,
  )
  assert_true(
    payload_err(() => {
      @paymos.CreateInvoiceRequest::new("prj_1", "10.125", "KWD", "ord-kwd").to_json_string()
    })
    is None,
  )
  assert_true(
    payload_err(() => {
      @paymos.CreateInvoiceRequest::new(
        "prj_1",
        "0.123456",
        "XAUT",
        "ord-xaut",
        network=Some("ERC20"),
      ).to_json_string()
    })
    is None,
  )
  // Empty products array rejected.
  assert_true(
    payload_err(() => {
      @paymos.CreateInvoiceRequest::new(
        "prj_1",
        "10.00",
        "USD",
        "ord-empty",
        products=@paymos.ProductsOption::Items([]),
      ).to_json_string()
    })
    is Some(_),
  )

  // CancelInvoiceRequest: 1..=500 Unicode chars.
  let cancel_ok = @paymos.CancelInvoiceRequest::new("Customer requested cancel").to_json_string()
  assert_eq(cancel_ok, "{\"reason\":\"Customer requested cancel\"}")
  assert_true(
    payload_err(() => @paymos.CancelInvoiceRequest::new("")) is Some(_),
  )
  assert_true(
    payload_err(() => @paymos.CancelInvoiceRequest::new("   ")) is Some(_),
  )
  let exact_500 = String::make(500, 'a')
  assert_true(
    payload_err(() => @paymos.CancelInvoiceRequest::new(exact_500)) is None,
  )
  let over_500 = String::make(501, 'a')
  assert_true(
    payload_err(() => @paymos.CancelInvoiceRequest::new(over_500)) is Some(_),
  )

  // CreatePaymentChannelRequest: ONLY project_id and external_id.
  let ch = @paymos.CreatePaymentChannelRequest::new("prj_1", "cust-42").to_json_string()
  assert_eq(ch, "{\"project_id\":\"prj_1\",\"external_id\":\"cust-42\"}")
  assert_true(
    payload_err(() => @paymos.CreatePaymentChannelRequest::new("", "cust-42"))
    is Some(_),
  )
  assert_true(
    payload_err(() => @paymos.CreatePaymentChannelRequest::new("prj_1", "  "))
    is Some(_),
  )
}

///|
test "RFC 9457 headers, fail-closed O(N) redaction, and safe truncation" {
  assert_eq(@paymos.problem_response_headers(), [
    ("Content-Type", "application/problem+json; charset=utf-8"),
    ("X-Content-Type-Options", "nosniff"),
    ("Cache-Control", "no-store"),
  ])

  let sk_prefix = "sk_live_"
  let raw = "auth failed pk_live_abc " +
    sk_prefix +
    "xyz rk_test_123 whsec_999 sig t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
  let clean = @paymos.redact_secrets(raw)
  assert_false(clean.contains("pk_live_abc"))
  assert_false(clean.contains("xyz"))
  assert_false(clean.contains("rk_test_123"))
  assert_false(clean.contains("whsec_999"))
  assert_false(clean.contains("8f62822925c2d12a"))
  assert_true(clean.contains(@paymos.redacted))

  // Punctuation inside secrets (!, @, #, $).
  assert_eq(
    @paymos.redact_secrets("token=" + sk_prefix + "!secret end"),
    "token=[REDACTED] end",
  )
  assert_eq(
    @paymos.redact_secrets("sig=whsec_foo@bar#baz$123, ok"),
    "sig=[REDACTED], ok",
  )

  // Control-character splicing fails closed unconditionally.
  assert_eq(
    @paymos.redact_secrets("err s\n" + "k_live_sec123"),
    @paymos.redacted,
  )
  assert_eq(
    @paymos.redact_secrets("err w\u{0000}hsec_nul999"),
    @paymos.redacted,
  )
  assert_eq(
    @paymos.redact_secrets("err sk_\u{2028}live_ls999"),
    @paymos.redacted,
  )

  // JSON \b, \f, \v, \0 escapes before secrets.
  for esc in ["\\b", "\\f", "\\v", "\\0"] {
    let sample = "x" + esc + sk_prefix + "esc99"
    let r = @paymos.redact_secrets(sample)
    assert_false(r.contains("esc99"))
    assert_true(r.contains(@paymos.redacted))
  }

  // Braced \u{...}, 8-digit \UXXXXXXXX, surrogate pairs, and lone surrogates.
  assert_eq(
    @paymos.redact_secrets("val=\\u{73}\\u{6b}\\u{005f}live_braced42"),
    "val=[REDACTED]",
  )
  assert_eq(
    @paymos.redact_secrets("val=\\U00000073\\U0000006b_live_wide88"),
    "val=[REDACTED]",
  )
  assert_eq(
    @paymos.redact_secrets("{\"msg\":\"\\uD83E\\uDD80" + sk_prefix + "abc\"}"),
    "{\"msg\":\"\\uD83E\\uDD80[REDACTED]\"}",
  )
  assert_eq(@paymos.redact_secrets("\\uD800whsec_abc"), "\\uD800[REDACTED]")
  assert_eq(@paymos.redact_secrets("\\uDC00whsec_low"), "\\uDC00[REDACTED]")

  // Pass-0 prefix blinding (%C2%A0, %E2%80%8B, \u0130, \u212a, raw İ/K).
  assert_false(
    @paymos.redact_secrets("x%C2%A0" + sk_prefix + "nbsp1").contains("nbsp1"),
  )
  assert_false(
    @paymos.redact_secrets("x%E2%80%8Bwhsec_zwsp1").contains("zwsp1"),
  )
  assert_false(
    @paymos.redact_secrets("x\\u0130" + sk_prefix + "doti1").contains("doti1"),
  )
  assert_false(
    @paymos.redact_secrets("x\\u212a" + sk_prefix + "kelv1").contains("kelv1"),
  )
  let clean_uni = @paymos.redact_secrets(
    "İ" + sk_prefix + "rawi1 Kwhsec_rawk1",
  )
  assert_false(clean_uni.contains("rawi1"))
  assert_false(clean_uni.contains("rawk1"))

  // HMAC-SHA256, Bearer, Basic credentials & Basic realm preserved.
  let clean_hmac_nul = @paymos.redact_secrets(
    "Authorization: HMAC-SHA256%00pk_live_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
  )
  assert_false(clean_hmac_nul.contains("AS+pbf8GlSGee9Oh"))
  assert_true(clean_hmac_nul.contains(@paymos.redacted))

  let clean_hmac_plus = @paymos.redact_secrets(
    "header HMAC-SHA256+rk_live_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
  )
  assert_false(clean_hmac_plus.contains("AS+pbf8GlSGee9Oh"))
  assert_false(clean_hmac_plus.contains("rk_live_key"))

  let clean_bearer = @paymos.redact_secrets(
    "hdr Bearer%09eyJhbGciOiJIUzI1NiJ9.payload.sig",
  )
  assert_false(clean_bearer.contains("eyJhbGci"))
  assert_true(clean_bearer.contains(@paymos.redacted))

  assert_eq(
    @paymos.redact_secrets("hdr Basic dXNlcjpwYXNz"),
    "hdr Basic [REDACTED]",
  )
  let basic_realm = "WWW-Authenticate: Basic realm=\"Paymos\""
  assert_eq(@paymos.redact_secrets(basic_realm), basic_realm)

  // Spliced auth scheme with [REDACTED] prefix cannot bypass post-verify.
  assert_eq(
    @paymos.redact_secrets(
      "Authorization: Be\u{0000}arer [REDACTED]eyJhbGciOiJIUzI1NiJ9",
    ),
    @paymos.redacted,
  )
  assert_eq(
    @paymos.redact_secrets(
      "Authorization: HMAC-\u{0000}SHA256 [REDACTED]:sig123456",
    ),
    @paymos.redacted,
  )

  // Standalone v1= hex, reversed v1=,t=, spaced multi-v1, benign short v1=.
  assert_eq(
    @paymos.redact_secrets("sig v1=8f62822925c2d12af1b822edcc1e9392"),
    "sig [REDACTED]",
  )
  assert_eq(
    @paymos.redact_secrets(
      "hdr v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b, t=1700000000",
    ),
    "hdr [REDACTED]",
  )
  assert_eq(
    @paymos.redact_secrets(
      "hdr t=1700000000, v1=abc, v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
    ),
    "hdr [REDACTED]",
  )
  assert_eq(@paymos.redact_secrets("api v1=123 ok"), "api v1=123 ok")

  // Multi-pass percent-encoding, JSON \u00XX, %0A/%09, and deep fail-closed.
  assert_eq(
    @paymos.redact_secrets("err=sk%255Flive%255Ftop999"),
    "err=[REDACTED]",
  )
  assert_false(
    @paymos.redact_secrets("{\"msg\":\"\\u0073\\u006b_live_j42\"}").contains(
      "j42",
    ),
  )
  assert_false(
    @paymos.redact_secrets("prefix%0A" + sk_prefix + "lf9").contains("lf9"),
  )
  assert_false(@paymos.redact_secrets("prefix%09whsec_tab9").contains("tab9"))
  assert_eq(
    @paymos.redact_secrets("sk%252525252525255Flive_deep9"),
    @paymos.redacted,
  )

  // Truncation NEVER splits [REDACTED] or multi-byte UTF-8 / UTF-16 sequences.
  let with_secret = "err " + sk_prefix + "a123456 tail"
  for limit = 4; limit <= 19; limit = limit + 1 {
    let truncated = @paymos.redact_and_truncate(with_secret, limit)
    assert_true(@utf8.encode(truncated).length() <= limit)
    assert_false(truncated.contains("a123456"))
    if truncated.contains("[") {
      assert_true(truncated.contains(@paymos.redacted))
    }
  }
  let utf8_msg = "Price €10 🌙 " + sk_prefix + "tail9"
  for limit = 4; limit <= 40; limit = limit + 1 {
    let truncated = @paymos.redact_and_truncate(utf8_msg, limit)
    assert_true(@utf8.encode(truncated).length() <= limit)
    assert_false(@paymos.has_unpaired_surrogate(truncated))
    assert_false(truncated.contains("tail9"))
  }

  // ProblemDetails::parse strictly respects max_len across every field.
  let long_problem = "{\"type\":\"https://paymos.io/docs/errors/codes#validation_failed\",\"title\":\"Very Long Validation Title\",\"status\":400,\"detail\":\"Long error detail text\",\"code\":\"validation_failed_long\",\"field\":\"destination_address\",\"errors\":[{\"code\":\"field_required_long\",\"field\":\"destination_address\",\"message\":\"Long field message\"}]}"
  let small = @paymos.ProblemDetails::parse(long_problem, 400, max_len=12)
  assert_true(@utf8.encode(small.type_uri).length() <= 12)
  assert_true(@utf8.encode(small.title).length() <= 12)
  assert_true(@utf8.encode(small.detail).length() <= 12)
  assert_true(@utf8.encode(small.code.unwrap()).length() <= 12)
  assert_true(@utf8.encode(small.field.unwrap()).length() <= 12)
  let first_err = small.first_field_error().unwrap()
  assert_true(@utf8.encode(first_err.code.unwrap()).length() <= 12)
  assert_true(@utf8.encode(first_err.field.unwrap()).length() <= 12)
  assert_true(@utf8.encode(first_err.message.unwrap()).length() <= 12)

  // ProblemDetails::new builds canonical type URI and redacts detail.
  let p = @paymos.ProblemDetails::new(
    "invalid_checkout_url",
    400,
    "Invalid Checkout URL",
    "Rejected " + sk_prefix + "oops",
    field=Some("url"),
  )
  assert_eq(
    p.type_uri,
    "https://paymos.io/docs/errors/codes#invalid_checkout_url",
  )
  assert_eq(p.detail, "Rejected [REDACTED]")
}

///|
test "audit regressions: C-1, H-1..H-4 redactor hardening and O(N) 5000-repeat inputs" {
  let sk_prefix = "sk_live_"

  // C-1: Underscore (raw, %5F, \u005f) is a valid delimiter before secrets, auth headers, and v1=.
  assert_eq(
    @paymos.redact_secrets("inv_sk_test_secret123456"),
    "inv_[REDACTED]",
  )
  let pct_under = @paymos.redact_secrets("x%5F" + sk_prefix + "sec99")
  assert_false(pct_under.contains("sec99"))
  assert_true(pct_under.contains(@paymos.redacted))
  let uni_under = @paymos.redact_secrets("x\\u005f" + sk_prefix + "sec99")
  assert_false(uni_under.contains("sec99"))
  assert_true(uni_under.contains(@paymos.redacted))
  assert_eq(
    @paymos.redact_secrets("hdr_Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"),
    "hdr_Bearer [REDACTED]",
  )
  let under_hmac = @paymos.redact_secrets(
    "auth_HMAC-SHA256 pk_live_x:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
  )
  assert_false(under_hmac.contains("pk_live_x"))
  assert_false(under_hmac.contains("AS+pbf8GlS"))
  assert_eq(under_hmac, "auth_HMAC-SHA256 [REDACTED]")
  assert_eq(
    @paymos.redact_secrets("sig_v1=8f62822925c2d12af1b822edcc1e9392"),
    "sig_[REDACTED]",
  )
  // Benign underscore identifiers remain untouched.
  assert_eq(@paymos.redact_secrets("my_basic_plan"), "my_basic_plan")
  assert_eq(@paymos.redact_secrets("is_bearer_token"), "is_bearer_token")
  assert_eq(@paymos.redact_secrets("foo_v1=123"), "foo_v1=123")

  // H-1: Arbitrary leading zeros inside braced \u{000...HEX}.
  assert_eq(
    @paymos.redact_secrets("val=\\u{000000000073}\\u{00000000006b}_live_z99"),
    "val=[REDACTED]",
  )
  assert_eq(
    @paymos.redact_secrets("val=\\u{0000000000000000000077}hsec_zero99"),
    "val=[REDACTED]",
  )
  // Out-of-range braced unicode does not hang or panic.
  assert_eq(@paymos.redact_secrets("ok \\u{110000} end"), "ok \\u{110000} end")

  // H-2: Surrogate and out-of-range 8-hex \UXXXXXXXX Pass-0 blinding defeated.
  let u_sur1 = @paymos.redact_secrets("\\U0000D800" + sk_prefix + "sur1")
  assert_false(u_sur1.contains("sur1"))
  assert_true(u_sur1.contains(@paymos.redacted))
  let u_sur2 = @paymos.redact_secrets("\\U0000DFFFwhsec_sur2")
  assert_false(u_sur2.contains("sur2"))
  assert_true(u_sur2.contains(@paymos.redacted))
  let u_oor1 = @paymos.redact_secrets("\\U11111111" + sk_prefix + "oor1")
  assert_false(u_oor1.contains("oor1"))
  assert_true(u_oor1.contains(@paymos.redacted))
  let u_oor2 = @paymos.redact_secrets("\\UFFFFFFFFwhsec_oor2")
  assert_false(u_oor2.contains("oor2"))
  assert_true(u_oor2.contains(@paymos.redacted))

  // H-3: Non-ASCII UTF-8 whitespace / zero-width separators and quoted credentials.
  let auth_hdr = "Auth" + "orization: "
  for
    sep in [
      "\u{00a0}", "\u{200b}", "\u{2000}", "\u{202f}", "\u{3000}", "\u{feff}",
    ] {
    let b_out = @paymos.redact_secrets(
      auth_hdr + "Bearer" + sep + "eyJhbGciOiJIUzI1NiJ9.p.s",
    )
    assert_false(b_out.contains("eyJhbGci"))
    assert_true(b_out.contains(@paymos.redacted))
  }
  let pct_nbsp = @paymos.redact_secrets(
    auth_hdr + "Bearer%C2%A0eyJhbGciOiJIUzI1NiJ9.p.s",
  )
  assert_false(pct_nbsp.contains("eyJhbGci"))
  let pct_zwsp = @paymos.redact_secrets(auth_hdr + "Basic%E2%80%8BdXNlcjpwYXNz")
  assert_false(pct_zwsp.contains("dXNlcjpwYXNz"))
  assert_eq(
    @paymos.redact_secrets(auth_hdr + "Bearer \"eyJhbGciOiJIUzI1NiJ9\""),
    auth_hdr + "Bearer \"[REDACTED]\"",
  )
  assert_eq(
    @paymos.redact_secrets("Authorization: Basic 'dXNlcjpwYXNz'"),
    "Authorization: Basic '[REDACTED]'",
  )
  assert_eq(
    @paymos.redact_secrets("{\"h\":\"Bearer \\\"eyJhbGciOiJIUzI1NiJ9\\\"\"}"),
    "{\"h\":\"Bearer \\\"[REDACTED]\\\"\"}",
  )
  assert_eq(
    @paymos.redact_secrets("{\"h\":\"Basic \\'dXNlcjpwYXNz\\'\"}"),
    "{\"h\":\"Basic \\'[REDACTED]\\'\"}",
  )
  // Quoted Basic "realm=..." is treated as a credential, while unquoted WWW-Authenticate Basic realm="..." is preserved.
  assert_eq(
    @paymos.redact_secrets("Authorization: Basic \"realm=secret\""),
    "Authorization: Basic \"[REDACTED]\"",
  )
  assert_eq(
    @paymos.redact_secrets("WWW-Authenticate: Basic realm=\"Paymos\""),
    "WWW-Authenticate: Basic realm=\"Paymos\"",
  )

  // H-4: Webhook v1= with trailing non-hex ASCII letters still redacts; benign short v1= preserved.
  assert_eq(
    @paymos.redact_secrets(
      "t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005bXYZ",
    ),
    @paymos.redacted,
  )
  assert_eq(
    @paymos.redact_secrets(
      "err v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005bstatus=400",
    ),
    "err [REDACTED]=400",
  )
  assert_eq(@paymos.redact_secrets("api v1=123 ok"), "api v1=123 ok")
  assert_eq(@paymos.redact_secrets("api v1=beta2 ok"), "api v1=beta2 ok")

  // L-4 & L-5: ProblemDetails::new fragment sanitization and ProblemDetails::parse 100-item cap.
  let dirty_code = @paymos.ProblemDetails::new(
    "bad code#frag?x=1/2\\3", 400, "Bad Request", "Detail",
  )
  assert_eq(dirty_code.code, Some("badcodefragx123"))
  assert_eq(
    dirty_code.type_uri,
    "https://paymos.io/docs/errors/codes#badcodefragx123",
  )
  let secret_code = @paymos.ProblemDetails::new(
    sk_prefix + "leak1",
    400,
    "Bad Request",
    "Detail",
  )
  assert_eq(secret_code.code, Some("client_error"))
  assert_eq(
    secret_code.type_uri,
    "https://paymos.io/docs/errors/codes#client_error",
  )
  assert_false(secret_code.type_uri.contains("leak1"))

  let errs_sb = StringBuilder::StringBuilder()
  errs_sb.write_string("{\"status\":400,\"title\":\"Many\",\"errors\":[")
  for i = 0; i < 120; i = i + 1 {
    if i > 0 {
      errs_sb.write_char(',')
    }
    errs_sb.write_string(
      "{\"code\":\"e\",\"field\":\"f\",\"message\":\"m" + i.to_string() + "\"}",
    )
  }
  errs_sb.write_string("]}")
  let capped = @paymos.ProblemDetails::parse(errs_sb.to_string(), 400)
  assert_eq(capped.errors.length(), @paymos.max_problem_field_errors)
  assert_eq(capped.errors.length(), 100)

  // L-7: O(N) linear behavior on 5000-repeat adversarial inputs.
  let rep_pct = StringBuilder::StringBuilder()
  let rep_uni = StringBuilder::StringBuilder()
  let rep_sig = StringBuilder::StringBuilder()
  for _i = 0; _i < 5000; _i = _i + 1 {
    rep_pct.write_string("a%")
    rep_uni.write_string("\\u")
    rep_sig.write_string("v1=1,")
  }
  rep_pct.write_string(" " + sk_prefix + "tail1")
  rep_uni.write_string(" whsec_tail2")
  rep_sig.write_string(" " + sk_prefix + "tail3")
  let r1 = @paymos.redact_secrets(rep_pct.to_string())
  let r2 = @paymos.redact_secrets(rep_uni.to_string())
  let r3 = @paymos.redact_secrets(rep_sig.to_string())
  assert_false(r1.contains("tail1"))
  assert_true(r1.has_suffix(@paymos.redacted))
  assert_false(r2.contains("tail2"))
  assert_true(r2.has_suffix(@paymos.redacted))
  assert_false(r3.contains("tail3"))
  assert_true(r3.has_suffix(@paymos.redacted))
}

///|
test "audit regressions: H-5..H-7, M-1..M-2, L-2, L-7 auth, crypto, webhook, and payloads" {
  let pk_test = @paymos.ApiCredentials::new("pk_test_abc", "sk_test_sec")

  // H-5: Reject ';' and '%3B' in API paths and verify multi-pass endpoint_auth_for_path.
  for
    semi_path in [
      "/v1/time;foo", "/v1/balances;x=1", "/v1/withdrawals;x=1", "/v1/sandbox;x=1/invoices",
      "/v1/balances%3Bx=1", "/v1/time%3Bfoo",
    ] {
    assert_true(
      auth_err(() => {
        @paymos.sign_request(pk_test, "GET", semi_path, "", "", 1700000000L)
      })
      is Some(@paymos.AuthError::InvalidPath(_)),
    )
  }
  assert_eq(
    @paymos.endpoint_auth_for_path("GET", "/v1/%74ime"),
    (@paymos.EndpointAuth::Unsigned, false),
  )
  assert_eq(
    @paymos.endpoint_auth_for_path("GET", "/v1/%2574ime"),
    (@paymos.EndpointAuth::Unsigned, false),
  )
  assert_eq(
    @paymos.endpoint_auth_for_path("GET", "/v1/time;foo"),
    (@paymos.EndpointAuth::Unsigned, false),
  )
  assert_eq(
    @paymos.endpoint_auth_for_path("GET", "/v1/%62alances"),
    (@paymos.EndpointAuth::Payout, false),
  )
  assert_eq(
    @paymos.endpoint_auth_for_path("GET", "/v1/balances;x=1"),
    (@paymos.EndpointAuth::Payout, false),
  )
  assert_eq(
    @paymos.endpoint_auth_for_path("POST", "/v1/%73andbox/%77ithdrawals/wdr_1"),
    (@paymos.EndpointAuth::Payout, true),
  )
  assert_eq(
    @paymos.endpoint_auth_for_path(
      "POST", "/v1/%2573andbox/%2577ithdrawals/wdr_1",
    ),
    (@paymos.EndpointAuth::Payout, true),
  )
  assert_eq(
    @paymos.endpoint_auth_for_path("POST", "/v1/sandbox;x=1/invoices"),
    (@paymos.EndpointAuth::Payment, true),
  )

  // H-6: Strict project_id, external_order_id/external_id, client_id, products, and refund invoice_id validation.
  for bad_prj in ["proj_1", "prj_", "prj_a/b", "prj_a b", "wgt_123"] {
    assert_true(
      payload_err(() => {
        @paymos.CreateInvoiceRequest::new(bad_prj, "10.00", "USD", "ord-1").to_json_string()
      })
      is Some(_),
    )
    assert_true(
      payload_err(() => {
        @paymos.CreatePaymentChannelRequest::new(bad_prj, "ext-1")
      })
      is Some(_),
    )
  }
  let over_128 = String::make(129, 'a')
  for
    bad_ext in [
      over_128,
      "wgt_pub123",
      "WGT_pub123",
      "ord_sk_test_123",
      "ord_" + "sk_live_" + "123",
    ] {
    assert_true(
      payload_err(() => {
        @paymos.CreateInvoiceRequest::new("prj_1", "10.00", "USD", bad_ext).to_json_string()
      })
      is Some(_),
    )
    assert_true(
      payload_err(() => {
        @paymos.CreatePaymentChannelRequest::new("prj_1", bad_ext)
      })
      is Some(_),
    )
    assert_true(
      payload_err(() => {
        @paymos.CreateRefundRequest::new(
          "inv_1234",
          @paymos.RefundMode::Full,
          bad_ext,
        )
      })
      is Some(_),
    )
  }
  assert_true(
    payload_err(() => {
      @paymos.CreateInvoiceRequest::new(
        "prj_1",
        "10.00",
        "USD",
        "ord-cid",
        client_id=Some(String::make(201, 'c')),
      ).to_json_string()
    })
    is Some(_),
  )
  assert_true(
    payload_err(() => {
      @paymos.CreateInvoiceRequest::new(
        "prj_1",
        "10.00",
        "USD",
        "ord-cid-sec",
        client_id=Some("cid_sk_test_1"),
      ).to_json_string()
    })
    is Some(_),
  )
  assert_true(
    payload_err(() => {
      @paymos.CreateInvoiceRequest::new(
        "prj_1",
        "10.00",
        "USD",
        "ord-title",
        products=@paymos.ProductsOption::Items([
          {
            title: String::make(201, 't'),
            description: None,
            quantity: 1,
            unit_amount: "10.00",
          },
        ]),
      ).to_json_string()
    })
    is Some(_),
  )
  assert_true(
    payload_err(() => {
      @paymos.CreateInvoiceRequest::new(
        "prj_1",
        "10.00",
        "USD",
        "ord-desc",
        products=@paymos.ProductsOption::Items([
          {
            title: "Item",
            description: Some(String::make(2001, 'd')),
            quantity: 1,
            unit_amount: "10.00",
          },
        ]),
      ).to_json_string()
    })
    is Some(_),
  )
  // Blank trimmed product description is omitted cleanly from JSON.
  let blank_desc_json = @paymos.CreateInvoiceRequest::new(
    "prj_1",
    "10.00",
    "USD",
    "ord-blank-desc",
    products=@paymos.ProductsOption::Items([
      {
        title: "Item",
        description: Some("   "),
        quantity: 1,
        unit_amount: "10.00",
      },
    ]),
  ).to_json_string()
  assert_false(blank_desc_json.contains("\"description\""))
  // CreateRefundRequest rejects invalid / non-inv_* invoice IDs.
  for
    bad_inv in [
      "inv_", "ord_1234", "wgt_1234", "inv_a/b", "inv_12..34", "inv_sk_test_1",
    ] {
    assert_true(
      payload_err(() => {
        @paymos.CreateRefundRequest::new(
          bad_inv,
          @paymos.RefundMode::Full,
          "ref-1",
        )
      })
      is Some(_),
    )
  }

  // H-7: Int64 overflow rejected in parse_server_time and parse_webhook_event.
  assert_true(
    auth_err(() => {
      @paymos.parse_server_time("{\"server_time\":9223372036854775808}")
    })
    is Some(_),
  )
  assert_true(
    auth_err(() => {
      @paymos.parse_server_time("{\"server_time\":-9223372036854775809}")
    })
    is Some(_),
  )
  let wh = @paymos.WebhookVerifier::new("whsec_overflow_test")
  for ov_ts in ["9223372036854775808", "-9223372036854775809"] {
    let ov_body = @utf8.encode(
      "{\"event_id\":\"evt_ov\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":" +
      ov_ts +
      ",\"data\":{}}",
    )
    let ov_hdr = @paymos.build_webhook_signature_header(
      "whsec_overflow_test", 1700000000L, ov_body,
    )
    assert_true(
      webhook_err(() => wh.parse_webhook_event(ov_hdr, ov_body, 1700000000L))
      is Some(@paymos.WebhookError::InvalidPayload(_)),
    )
  }

  // M-1: constant_time_eq_str distinguishes distinct unpaired UTF-16 surrogates.
  let sur_a = Bytes::from_array([b'\x00', b'\xd8']).to_unchecked_string()
  let sur_b = Bytes::from_array([b'\x01', b'\xd8']).to_unchecked_string()
  assert_true(@paymos.has_unpaired_surrogate(sur_a))
  assert_true(@paymos.constant_time_eq_str(sur_a, sur_a))
  assert_false(@paymos.constant_time_eq_str(sur_a, sur_b))

  // L-2: Unpaired surrogate request body raises AuthError::InvalidBody.
  assert_true(
    auth_err(() => {
      @paymos.sign_request(
        pk_test, "POST", "/v1/invoices", "", sur_a, 1700000000L,
      )
    })
    is Some(@paymos.AuthError::InvalidBody(_)),
  )

  // M-2: Query embedded key prefix rejection (raw + percent-decoded) and SignedRequest Show/Debug redaction.
  for
    bad_q in [
      "?k=" + "sk_live_" + "abc",
      "?k=sk%5Flive%5Fabc",
      "?k=sk%255Flive%255Fabc",
      "?k=wgt_pub123",
      "?a=1%0Ab=2",
      "?k=sk%252525252525255Flive_deep",
    ] {
    assert_true(
      auth_err(() => @paymos.normalize_raw_query(bad_q))
      is Some(@paymos.AuthError::InvalidQuery(_)),
    )
  }
  let signed = @paymos.sign_request(
    pk_test, "GET", "/v1/invoices", "?note=Bearer+eyJhbGciOiJIUzI1NiJ9", "", 1700000000L,
  )
  let s_show = Show::to_string(signed)
  let s_dbg = Debug::to_repr(signed).to_string()
  assert_false(s_show.contains(signed.signature))
  assert_false(s_show.contains(signed.authorization))
  assert_false(s_show.contains("eyJhbGciOiJIUzI1NiJ9"))
  assert_true(s_show.contains(@paymos.redacted))
  assert_false(s_dbg.contains(signed.signature))
  assert_false(s_dbg.contains(signed.authorization))
  assert_false(s_dbg.contains("eyJhbGciOiJIUzI1NiJ9"))
  assert_true(s_dbg.contains(@paymos.redacted))

  // L-7: Empty key / secret / bare "whsec_" rejection + multibyte UTF-8 SHA-256 & query.
  assert_true(
    auth_err(() => @paymos.ApiCredentials::new("", "sk_test_1")) is Some(_),
  )
  assert_true(
    auth_err(() => @paymos.ApiCredentials::new("pk_test_1", "")) is Some(_),
  )
  assert_true(webhook_err(() => @paymos.WebhookVerifier::new("")) is Some(_))
  assert_true(
    webhook_err(() => @paymos.WebhookVerifier::new("whsec_")) is Some(_),
  )
  assert_true(webhook_err(() => wh.with_previous_secret("")) is Some(_))
  assert_true(webhook_err(() => wh.with_previous_secret("whsec_")) is Some(_))
  assert_eq(
    @paymos.sha256_hex(@utf8.encode("café")),
    "850f7dc43910ff890f8879c0ed26fe697c93a067ad93a7d50f466a7028a9bf4e",
  )
  assert_eq(
    @paymos.sha256_hex(@utf8.encode("€ 🌙")),
    "b638b143ce51b0a2ffb9bde82e95033df24b2fff133731fc92683d0c5618b146",
  )
  assert_eq(
    @paymos.build_canonical_query([("note", "€ 🌙"), ("city", "café")]),
    "?city=caf%C3%A9&note=%E2%82%AC%20%F0%9F%8C%99",
  )
}

///|
test "audit regressions R2-H1 & L-R2-1: adjacent repeated auth schemes and 5000-repeat O(N)" {
  let jwt = "eyJhbGciOiJIUzI1NiJ9.payload.sig99"
  let hmac_cred = "pk_live_abc:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
  let basic_cred = "dXNlcjpwYXNz"

  // Adjacent repeated auth-scheme keywords must never hide the trailing credential.
  let repeated_cases : Array[(String, String)] = [
    ("Bearer Bearer " + jwt, jwt),
    ("HMAC-SHA256 HMAC-SHA256 " + hmac_cred, "AS+pbf8GlSGee9Oh"),
    ("Basic Basic " + basic_cred, basic_cred),
    ("Bearer+Bearer " + jwt, jwt),
    ("HMAC-SHA256+HMAC-SHA256 " + hmac_cred, "AS+pbf8GlSGee9Oh"),
    ("Bearer foo_Bearer " + jwt, jwt),
    ("Bearer \"Bearer " + jwt + "\"", jwt),
    ("Basic realm=Basic " + basic_cred, basic_cred),
  ]
  for pair in repeated_cases {
    let (sample, secret_part) = pair
    let out = @paymos.redact_secrets(sample)
    assert_false(out.contains(secret_part))
    assert_false(out.contains("pk_live_abc"))
    assert_true(out.contains(@paymos.redacted))
  }

  // Exact structural checks on representative cases.
  assert_eq(
    @paymos.redact_secrets("Bearer Bearer " + jwt),
    "Bearer [REDACTED] [REDACTED]",
  )
  assert_eq(
    @paymos.redact_secrets("Bearer \"Bearer " + jwt + "\""),
    "Bearer \"[REDACTED] [REDACTED]\"",
  )
  assert_eq(
    @paymos.redact_secrets("Basic Basic " + basic_cred),
    "Basic [REDACTED] [REDACTED]",
  )

  // 5000-repeat O(N) adversarial inputs across auth schemes and key prefixes.
  let rep_hmac_plus = StringBuilder::StringBuilder()
  let rep_hmac_sp = StringBuilder::StringBuilder()
  let rep_bearer_plus = StringBuilder::StringBuilder()
  let rep_bearer_sp = StringBuilder::StringBuilder()
  let rep_pk = StringBuilder::StringBuilder()
  for _i = 0; _i < 5000; _i = _i + 1 {
    rep_hmac_plus.write_string("HMAC-SHA256+")
    rep_hmac_sp.write_string("HMAC-SHA256 ")
    rep_bearer_plus.write_string("Bearer+")
    rep_bearer_sp.write_string("Bearer ")
    rep_pk.write_string("pk_test_")
  }
  rep_hmac_plus.write_string(hmac_cred)
  rep_hmac_sp.write_string(hmac_cred)
  rep_bearer_plus.write_string(jwt)
  rep_bearer_sp.write_string(jwt)
  rep_pk.write_string("secret99")

  let out_hp = @paymos.redact_secrets(rep_hmac_plus.to_string())
  assert_false(out_hp.contains("AS+pbf8GlSGee9Oh"))
  assert_false(out_hp.contains("pk_live_abc"))
  assert_true(out_hp.contains(@paymos.redacted))

  let out_hs = @paymos.redact_secrets(rep_hmac_sp.to_string())
  assert_false(out_hs.contains("AS+pbf8GlSGee9Oh"))
  assert_false(out_hs.contains("pk_live_abc"))
  assert_true(out_hs.has_suffix(@paymos.redacted))

  let out_bp = @paymos.redact_secrets(rep_bearer_plus.to_string())
  assert_false(out_bp.contains("eyJhbGci"))
  assert_true(out_bp.contains(@paymos.redacted))

  let out_bs = @paymos.redact_secrets(rep_bearer_sp.to_string())
  assert_false(out_bs.contains("eyJhbGci"))
  assert_true(out_bs.has_suffix(@paymos.redacted))

  let out_pk = @paymos.redact_secrets(rep_pk.to_string())
  assert_false(out_pk.contains("secret99"))
  assert_eq(out_pk, @paymos.redacted)
}
