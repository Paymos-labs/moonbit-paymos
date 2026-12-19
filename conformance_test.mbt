///|
/// Self-contained Paymos cross-SDK conformance suite pinning all 20/20
/// cryptographic vectors (3 request signing + 1 standard multi-v1 webhook +
/// 16 TON raw/friendly/v1/v2 webhooks), RFC 9457 ProblemDetails envelopes,
/// and invoice/refund wire payloads from `sdk-conformance/contract.json`.

///|
fn lookup_json_path(root : Map[String, Json], path : Array[String]) -> Json? {
  if path.length() == 0 {
    return None
  }
  let mut cur : Json = Json::object(root)
  for seg in path {
    match cur {
      Json::Object(map) =>
        match map.get(seg) {
          Some(next) => cur = next
          None => return None
        }
      _ => return None
    }
  }
  Some(cur)
}

///|
test "vector 01: POST request signing" {
  let creds = @paymos.ApiCredentials::new("pk_test_key", "sk_test_secret")
  let signed = @paymos.sign_request(
    creds, "POST", "/v1/invoices", "", "{\"amount\":\"10.00\"}", 1700000000L,
  )
  assert_eq(
    signed.body_hash,
    "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
  )
  assert_eq(signed.signature, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")
  assert_eq(
    signed.authorization,
    "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
  )
  assert_eq(signed.auth_headers(), [
    (
      "Authorization", "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
    ),
    ("X-Request-Timestamp", "1700000000"),
  ])
}

///|
test "vector 02: POST empty body signing uses empty string body hash" {
  let creds = @paymos.ApiCredentials::new("pk_test_key", "sk_test_secret")
  let signed = @paymos.sign_request(
    creds, "POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "", "", 1700000000L,
  )
  assert_eq(signed.body_hash, "")
  assert_eq(signed.signature, "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=")
  assert_eq(
    signed.authorization,
    "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
  )
}

///|
test "vector 03: GET sorted RFC 3986 query signing" {
  let creds = @paymos.ApiCredentials::new("pk_test_key", "sk_test_secret")
  let query = @paymos.build_canonical_query([
    ("status", "paid_over"),
    ("project_id", "prj/a"),
    ("limit", "50"),
    ("status", "paid"),
  ])
  assert_eq(query, "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over")
  let signed = @paymos.sign_request(
    creds, "GET", "/v1/invoices", query, "", 1700000000L,
  )
  assert_eq(signed.body_hash, "")
  assert_eq(signed.signature, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=")
}

///|
test "vector 04: standard multi-v1 webhook verification" {
  let verifier = @paymos.WebhookVerifier::new("whsec_test_secret").with_tolerance_seconds(
    300L,
  )
  let header = "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
  let body = @utf8.encode(
    "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_123\"}}",
  )
  let verified = verifier.verify_at(header, body, 1700000000L)
  assert_eq(verified.timestamp, 1700000000L)
  assert_eq(verified.matched_signature_index, 1)
  assert_eq(verified.signature_count, 2)
  assert_eq(verified.matched_previous_secret, false)

  let ev = verifier.parse_webhook_event_strict(header, body, 1700000000L)
  assert_eq(ev.event_id, "evt_123")
  assert_eq(ev.event_type, "invoice.paid")
  assert_eq(ev.known_event_type, Some(@paymos.WebhookEventType::InvoicePaid))
  assert_eq(ev.version, 1)
  assert_eq(ev.occurred_at, 1700000000L)
  assert_eq(ev.data.get("invoice_id"), Some(Json::string("inv_123")))
}

///|
priv struct TonVector {
  name : String
  event_id : String
  event_type : String
  version : Int32
  header : String
  raw_body : String
  expect : Array[(Array[String], Json)]
}

///|
test "vectors 05..20: all 16 TON raw/friendly/v1/v2 webhooks" {
  let verifier = @paymos.WebhookVerifier::new("whsec_sdk_fixture")
  let now = 1700000000L
  let raw_addr = "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"
  let raw_contract = "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"
  let friendly_addr = "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"
  let friendly_contract = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"
  let ts_json = Json::number(1700000000.0, repr="1700000000")

  let vectors : Array[TonVector] = [
    // 5: invoice_raw
    {
      name: "invoice_raw",
      event_id: "evt_invoice_raw",
      event_type: "invoice.paid",
      version: 1,
      header: "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
      raw_body: "{\"event_id\":\"evt_invoice_raw\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\",\"expected\":\"10.50\"}}}",
      expect: [
        (["payment", "address"], Json::string(raw_addr)),
        (["payment", "contract_address"], Json::string(raw_contract)),
        (["payment", "expected"], Json::string("10.50")),
        (["payment", "network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
      ],
    },
    // 6: withdrawal_raw
    {
      name: "withdrawal_raw",
      event_id: "evt_withdrawal_raw",
      event_type: "withdrawal.completed",
      version: 1,
      header: "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
      raw_body: "{\"event_id\":\"evt_withdrawal_raw\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}",
      expect: [
        (["destination_address"], Json::string(raw_addr)),
        (["amount"], Json::string("10.50")),
        (["network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
      ],
    },
    // 7: refund_raw
    {
      name: "refund_raw",
      event_id: "evt_refund_raw",
      event_type: "withdrawal.completed",
      version: 1,
      header: "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
      raw_body: "{\"event_id\":\"evt_refund_raw\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"mode\":\"overpayment\",\"external_order_id\":\"refund-order-1\",\"status\":\"completed\",\"is_final\":true,\"is_test\":false,\"amount\":\"10.50\",\"currency\":\"USDT\",\"network\":\"TON\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"first_sender\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"created_at\":1700000000,\"completed_at\":1700000000}}",
      expect: [
        (["destination_address"], Json::string(raw_addr)),
        (["first_sender"], Json::string(raw_addr)),
        (["amount"], Json::string("10.50")),
        (["network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
        (["invoice_id"], Json::string("inv_1")),
        (["mode"], Json::string("overpayment")),
        (["external_order_id"], Json::string("refund-order-1")),
        (["is_final"], Json::boolean(true)),
        (["created_at"], ts_json),
        (["completed_at"], ts_json),
      ],
    },
    // 8: channel_deposit_raw
    {
      name: "channel_deposit_raw",
      event_id: "evt_channel_deposit_raw",
      event_type: "payment_channel.deposit.confirmed",
      version: 1,
      header: "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
      raw_body: "{\"event_id\":\"evt_channel_deposit_raw\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\",\"source_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}",
      expect: [
        (["contract_address"], Json::string(raw_contract)),
        (["source_address"], Json::string(raw_addr)),
        (["destination_address"], Json::string(raw_addr)),
        (["gross"], Json::string("10.50")),
        (["network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
      ],
    },
    // 9: invoice_friendly
    {
      name: "invoice_friendly",
      event_id: "evt_invoice_friendly",
      event_type: "invoice.paid",
      version: 1,
      header: "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
      raw_body: "{\"event_id\":\"evt_invoice_friendly\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"expected\":\"10.50\"}}}",
      expect: [
        (["payment", "address"], Json::string(friendly_addr)),
        (["payment", "contract_address"], Json::string(friendly_contract)),
        (["payment", "expected"], Json::string("10.50")),
        (["payment", "network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
      ],
    },
    // 10: withdrawal_friendly
    {
      name: "withdrawal_friendly",
      event_id: "evt_withdrawal_friendly",
      event_type: "withdrawal.completed",
      version: 1,
      header: "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
      raw_body: "{\"event_id\":\"evt_withdrawal_friendly\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}",
      expect: [
        (["destination_address"], Json::string(friendly_addr)),
        (["amount"], Json::string("10.50")),
        (["network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
      ],
    },
    // 11: refund_friendly
    {
      name: "refund_friendly",
      event_id: "evt_refund_friendly",
      event_type: "withdrawal.completed",
      version: 1,
      header: "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
      raw_body: "{\"event_id\":\"evt_refund_friendly\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"mode\":\"overpayment\",\"external_order_id\":\"refund-order-1\",\"status\":\"completed\",\"is_final\":true,\"is_test\":false,\"amount\":\"10.50\",\"currency\":\"USDT\",\"network\":\"TON\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"first_sender\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"created_at\":1700000000,\"completed_at\":1700000000,\"type\":\"refund\",\"project_id\":\"prj_1\"}}",
      expect: [
        (["destination_address"], Json::string(friendly_addr)),
        (["first_sender"], Json::string(friendly_addr)),
        (["amount"], Json::string("10.50")),
        (["network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
        (["invoice_id"], Json::string("inv_1")),
        (["mode"], Json::string("overpayment")),
        (["external_order_id"], Json::string("refund-order-1")),
        (["is_final"], Json::boolean(true)),
        (["created_at"], ts_json),
        (["completed_at"], ts_json),
        (["type"], Json::string("refund")),
        (["project_id"], Json::string("prj_1")),
      ],
    },
    // 12: channel_deposit_friendly
    {
      name: "channel_deposit_friendly",
      event_id: "evt_channel_deposit_friendly",
      event_type: "payment_channel.deposit.confirmed",
      version: 1,
      header: "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
      raw_body: "{\"event_id\":\"evt_channel_deposit_friendly\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"source_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}",
      expect: [
        (["contract_address"], Json::string(friendly_contract)),
        (["source_address"], Json::string(friendly_addr)),
        (["destination_address"], Json::string(friendly_addr)),
        (["gross"], Json::string("10.50")),
        (["network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
      ],
    },
    // 13: invoice_v1
    {
      name: "invoice_v1",
      event_id: "evt_invoice_v1",
      event_type: "invoice.paid",
      version: 1,
      header: "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
      raw_body: "{\"event_id\":\"evt_invoice_v1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\",\"expected\":\"10.50\"}}}",
      expect: [
        (["payment", "address"], Json::string(raw_addr)),
        (["payment", "contract_address"], Json::string(raw_contract)),
        (["payment", "expected"], Json::string("10.50")),
        (["payment", "network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
      ],
    },
    // 14: withdrawal_v1
    {
      name: "withdrawal_v1",
      event_id: "evt_withdrawal_v1",
      event_type: "withdrawal.completed",
      version: 1,
      header: "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
      raw_body: "{\"event_id\":\"evt_withdrawal_v1\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}",
      expect: [
        (["destination_address"], Json::string(raw_addr)),
        (["amount"], Json::string("10.50")),
        (["network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
      ],
    },
    // 15: refund_v1
    {
      name: "refund_v1",
      event_id: "evt_refund_v1",
      event_type: "withdrawal.completed",
      version: 1,
      header: "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
      raw_body: "{\"event_id\":\"evt_refund_v1\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"type\":\"refund\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"first_sender\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}",
      expect: [
        (["destination_address"], Json::string(raw_addr)),
        (["first_sender"], Json::string(raw_addr)),
        (["amount"], Json::string("10.50")),
        (["network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
        (["type"], Json::string("refund")),
        (["invoice_id"], Json::string("inv_1")),
      ],
    },
    // 16: channel_deposit_v1
    {
      name: "channel_deposit_v1",
      event_id: "evt_channel_deposit_v1",
      event_type: "payment_channel.deposit.confirmed",
      version: 1,
      header: "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
      raw_body: "{\"event_id\":\"evt_channel_deposit_v1\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\",\"source_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}",
      expect: [
        (["contract_address"], Json::string(raw_contract)),
        (["source_address"], Json::string(raw_addr)),
        (["destination_address"], Json::string(raw_addr)),
        (["gross"], Json::string("10.50")),
        (["network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
      ],
    },
    // 17: invoice_v2
    {
      name: "invoice_v2",
      event_id: "evt_invoice_v2",
      event_type: "invoice.paid",
      version: 2,
      header: "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
      raw_body: "{\"event_id\":\"evt_invoice_v2\",\"event_type\":\"invoice.paid\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"expected\":\"10.50\"}}}",
      expect: [
        (["payment", "address"], Json::string(friendly_addr)),
        (["payment", "contract_address"], Json::string(friendly_contract)),
        (["payment", "expected"], Json::string("10.50")),
        (["payment", "network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
      ],
    },
    // 18: withdrawal_v2
    {
      name: "withdrawal_v2",
      event_id: "evt_withdrawal_v2",
      event_type: "withdrawal.completed",
      version: 2,
      header: "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
      raw_body: "{\"event_id\":\"evt_withdrawal_v2\",\"event_type\":\"withdrawal.completed\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}",
      expect: [
        (["destination_address"], Json::string(friendly_addr)),
        (["amount"], Json::string("10.50")),
        (["network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
      ],
    },
    // 19: refund_v2
    {
      name: "refund_v2",
      event_id: "evt_refund_v2",
      event_type: "withdrawal.completed",
      version: 2,
      header: "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
      raw_body: "{\"event_id\":\"evt_refund_v2\",\"event_type\":\"withdrawal.completed\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"type\":\"refund\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"first_sender\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}",
      expect: [
        (["destination_address"], Json::string(friendly_addr)),
        (["first_sender"], Json::string(friendly_addr)),
        (["amount"], Json::string("10.50")),
        (["network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
        (["type"], Json::string("refund")),
        (["invoice_id"], Json::string("inv_1")),
      ],
    },
    // 20: channel_deposit_v2
    {
      name: "channel_deposit_v2",
      event_id: "evt_channel_deposit_v2",
      event_type: "payment_channel.deposit.confirmed",
      version: 2,
      header: "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
      raw_body: "{\"event_id\":\"evt_channel_deposit_v2\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"source_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}",
      expect: [
        (["contract_address"], Json::string(friendly_contract)),
        (["source_address"], Json::string(friendly_addr)),
        (["destination_address"], Json::string(friendly_addr)),
        (["gross"], Json::string("10.50")),
        (["network"], Json::string("TON")),
        (["is_test"], Json::boolean(false)),
      ],
    },
  ]

  assert_eq(vectors.length(), 16)
  for vec in vectors {
    let ev = verifier.parse_webhook_event_strict(
      vec.header,
      @utf8.encode(vec.raw_body),
      now,
    )
    assert_eq(ev.event_id, vec.event_id)
    assert_eq(ev.event_type, vec.event_type)
    assert_eq(ev.version, vec.version)
    assert_true(ev.known_event_type is Some(_))
    for exp in vec.expect {
      let (path, expected_val) = exp
      assert_eq(lookup_json_path(ev.data, path), Some(expected_val))
    }
    ignore(vec.name)
  }
}

///|
test "problem details flat and multi conformance" {
  let flat_json = "{\"type\":\"about:blank\",\"title\":\"Conflict\",\"status\":409,\"detail\":\"Conflict.\",\"code\":\"conflict\",\"field\":\"client_request_id\"}"
  let flat = @paymos.ProblemDetails::parse(flat_json, 409)
  assert_eq(flat.type_uri, "about:blank")
  assert_eq(flat.title, "Conflict")
  assert_eq(flat.status, 409)
  assert_eq(flat.category(), "conflict")
  assert_eq(flat.code, Some("conflict"))
  assert_eq(flat.field, Some("client_request_id"))
  assert_eq(flat.first_field_error(), None)

  let multi_json = "{\"type\":\"about:blank\",\"title\":\"Bad Request\",\"status\":400,\"detail\":\"Validation failed.\",\"code\":\"validation_failed\",\"errors\":[{\"code\":\"field_required\",\"field\":\"address\",\"message\":\"Required.\"}]}"
  let multi = @paymos.ProblemDetails::parse(multi_json, 400)
  assert_eq(multi.status, 400)
  assert_eq(multi.category(), "validation")
  assert_eq(multi.code, Some("validation_failed"))
  assert_eq(multi.errors.length(), 1)
  match multi.first_field_error() {
    Some(first) => {
      assert_eq(first.code, Some("field_required"))
      assert_eq(first.field, Some("address"))
      assert_eq(first.message, Some("Required."))
    }
    None => fail("expected one field error")
  }
}

///|
test "invoice product wire conformance payloads" {
  let single = @paymos.CreateInvoiceRequest::new(
    "prj_1",
    "47.00",
    "USD",
    "order-product-single",
    products=@paymos.ProductsOption::Items([
      {
        title: "Studio Pro",
        description: Some("One-month access"),
        quantity: 2,
        unit_amount: "24.50",
      },
    ]),
  ).to_json_string()
  assert_eq(
    single, "{\"project_id\":\"prj_1\",\"amount\":\"47.00\",\"currency\":\"USD\",\"external_order_id\":\"order-product-single\",\"products\":[{\"title\":\"Studio Pro\",\"description\":\"One-month access\",\"quantity\":2,\"unit_amount\":\"24.50\"}]}",
  )

  let multi = @paymos.CreateInvoiceRequest::new(
    "prj_1",
    "59.00",
    "USD",
    "order-product-multi",
    products=@paymos.ProductsOption::Items([
      {
        title: "Studio Pro",
        description: Some("One-month access"),
        quantity: 2,
        unit_amount: "24.50",
      },
      {
        title: "Priority Support",
        description: None,
        quantity: 1,
        unit_amount: "12.00",
      },
    ]),
  ).to_json_string()
  assert_eq(
    multi, "{\"project_id\":\"prj_1\",\"amount\":\"59.00\",\"currency\":\"USD\",\"external_order_id\":\"order-product-multi\",\"products\":[{\"title\":\"Studio Pro\",\"description\":\"One-month access\",\"quantity\":2,\"unit_amount\":\"24.50\"},{\"title\":\"Priority Support\",\"quantity\":1,\"unit_amount\":\"12.00\"}]}",
  )

  let legacy = @paymos.CreateInvoiceRequest::new(
    "prj_1", "30.00", "USD", "order-legacy-1",
  ).to_json_string()
  assert_eq(
    legacy, "{\"project_id\":\"prj_1\",\"amount\":\"30.00\",\"currency\":\"USD\",\"external_order_id\":\"order-legacy-1\"}",
  )

  let null_products = @paymos.CreateInvoiceRequest::new(
    "prj_1",
    "30.00",
    "USD",
    "order-null-products-1",
    products=@paymos.ProductsOption::Null,
  ).to_json_string()
  assert_eq(
    null_products, "{\"project_id\":\"prj_1\",\"amount\":\"30.00\",\"currency\":\"USD\",\"external_order_id\":\"order-null-products-1\",\"products\":null}",
  )

  let refund_full = @paymos.CreateRefundRequest::new(
    "inv_74BPZFhr9qy9Uz2fbRkdJX",
    @paymos.RefundMode::Full,
    "refund-order-1",
  ).to_json_string()
  assert_eq(
    refund_full, "{\"invoice_id\":\"inv_74BPZFhr9qy9Uz2fbRkdJX\",\"mode\":\"full\",\"external_order_id\":\"refund-order-1\"}",
  )
}
