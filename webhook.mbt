///|
/// Constant-time Paymos `X-Webhook-Signature` verification, RFC 9110 header
/// name validation, and canonical webhook event envelope decoding.
///
/// Canonical header format:
///   `X-Webhook-Signature: t={unix_seconds},v1={64_lower_hex}[,v1=...]`
///
/// Signed message:
///   `{t}.{raw_utf8_body}`
///
/// Evaluates EVERY configured `(secret, v1)` pair in constant time without
/// early exit so timing cannot leak which secret or signature matched.

///|
/// Default replay protection window in seconds (5 minutes).
pub let default_tolerance_seconds : Int64 = 300L

///|
/// Maximum permitted replay protection window in seconds (24 hours).
pub let max_tolerance_seconds : Int64 = 86400L

///|
/// Default maximum accepted webhook payload size (1 MiB).
pub let default_max_body_bytes : Int32 = 1048576

///|
/// Hard upper bound on configurable `max_body_bytes` (10 MiB).
pub let max_allowed_body_bytes : Int32 = 10485760

///|
let max_webhook_header_length : Int32 = 8192

///|
let max_webhook_signatures : Int32 = 16

///|
let max_webhook_secret_length : Int32 = 512

///|
/// Errors returned while configuring a `WebhookVerifier` or verifying/decoding a webhook.
#derive(Eq, Debug)
pub(all) suberror WebhookError {
  Configuration(String)
  PayloadTooLarge
  InvalidHeaderName(String)
  ForbiddenHeaderAlias(String)
  MalformedHeader(String)
  TimestampOutsideTolerance(timestamp~ : Int64, skew_seconds~ : Int64)
  SignatureMismatch
  InvalidPayload(String)
  UnknownEventType
  InvalidClock
}

///|
/// Metadata returned when webhook signature verification succeeds.
#derive(Eq, Debug)
pub(all) struct VerifiedSignature {
  timestamp : Int64
  matched_signature_index : Int32
  matched_previous_secret : Bool
  signature_count : Int32
  skew_seconds : Int64
}

///|
/// Parsed representation of a valid `X-Webhook-Signature` header.
#derive(Eq, Debug)
pub(all) struct ParsedSignatureHeader {
  timestamp : Int64
  signatures : Array[String]
}

///|
/// Verified and decoded Paymos webhook event envelope.
#derive(Eq)
pub(all) struct WebhookEvent {
  event_id : String
  event_type : String
  known_event_type : WebhookEventType?
  version : Int32
  occurred_at : Int64
  data : Map[String, Json]
}

///|
/// Returns `true` iff `name` is a non-empty valid RFC 9110 HTTP field-name token (`tchar+`).
///
/// Allowed `tchar` characters (RFC 9110 Section 5.6.2):
/// `!`, `#`, `$`, `%`, `&`, `'`, `*`, `+`, `-`, `.`, `^`, `_`, `` ` ``, `|`, `~`, `0-9`, `A-Z`, `a-z`.
pub fn is_valid_rfc9110_header_name(name : String) -> Bool {
  if name.length() == 0 {
    return false
  }
  for i = 0; i < name.length(); i = i + 1 {
    let c = name[i].to_int()
    let ok = is_ascii_alnum(c) ||
      c == 0x21 ||
      c == 0x23 ||
      c == 0x24 ||
      c == 0x25 ||
      c == 0x26 ||
      c == 0x27 ||
      c == 0x2a ||
      c == 0x2b ||
      c == 0x2d ||
      c == 0x2e ||
      c == 0x5e ||
      c == 0x5f ||
      c == 0x60 ||
      c == 0x7c ||
      c == 0x7e
    if !ok {
      return false
    }
  }
  true
}

///|
fn is_forbidden_signature_alias(lower_name : String) -> Bool {
  if lower_name == "x-webhook-signature" {
    return false
  }
  if lower_name.contains("webhook-signature") ||
    lower_name == "x-signature" ||
    lower_name == "webhook-sig" {
    return true
  }
  lower_name.contains("paymos") &&
  (lower_name.contains("signature") || lower_name.contains("webhook"))
}

///|
/// Extracts ONLY the single canonical `X-Webhook-Signature` header (matched case-insensitively),
/// strictly validating every header name against RFC 9110 `tchar+` rules, rejecting duplicate
/// `X-Webhook-Signature` headers, and rejecting non-canonical signature header aliases.
pub fn extract_webhook_signature_header(
  headers : Array[(String, String)],
) -> String raise WebhookError {
  let mut found : String? = None
  for pair in headers {
    let (name, value) = pair
    if !is_valid_rfc9110_header_name(name) {
      raise WebhookError::InvalidHeaderName(
        "HTTP header name violates RFC 9110 token syntax.",
      )
    }
    let lower = ascii_to_lower(name)
    if is_forbidden_signature_alias(lower) {
      raise WebhookError::ForbiddenHeaderAlias(
        "Non-canonical webhook signature header alias rejected; only X-Webhook-Signature is accepted.",
      )
    }
    if lower == "x-webhook-signature" {
      if found is Some(_) {
        raise WebhookError::MalformedHeader(
          "Duplicate X-Webhook-Signature headers are not permitted.",
        )
      }
      found = Some(value)
    }
  }
  match found {
    Some(v) => v
    None =>
      raise WebhookError::MalformedHeader(
        "Required header X-Webhook-Signature is missing.",
      )
  }
}

///|
fn validate_webhook_secret(secret : String) -> Unit raise WebhookError {
  if !secret.has_prefix("whsec_") {
    raise WebhookError::Configuration(
      "webhook secret must start with 'whsec_'.",
    )
  }
  if secret.length() <= 6 || secret.length() > max_webhook_secret_length {
    raise WebhookError::Configuration(
      "webhook secret must have a non-empty suffix after 'whsec_' (up to 512 bytes).",
    )
  }
  for i = 0; i < secret.length(); i = i + 1 {
    let c = secret[i].to_int()
    if c < 0x21 || c > 0x7e {
      raise WebhookError::Configuration(
        "webhook secret must contain only printable non-whitespace ASCII characters.",
      )
    }
  }
}

///|
fn is_lower_hex64(s : String) -> Bool {
  if s.length() != 64 {
    return false
  }
  for i = 0; i < 64; i = i + 1 {
    let c = s[i].to_int()
    if !((c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66)) {
      return false
    }
  }
  true
}

///|
fn parse_positive_timestamp(s : String) -> Int64? {
  let len = s.length()
  if len == 0 || len > 16 {
    return None
  }
  let first = s[0].to_int()
  if first < 0x31 || first > 0x39 {
    return None
  }
  let mut acc = 0L
  for i = 0; i < len; i = i + 1 {
    let c = s[i].to_int()
    if c < 0x30 || c > 0x39 {
      return None
    }
    acc = acc * 10L + (c - 0x30).to_int64()
  }
  if acc <= 0L {
    None
  } else {
    Some(acc)
  }
}

///|
/// Strictly parses an `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`).
///
/// Rejects `t <= 0`, duplicate `t=`, leading-zero `t=`, uppercase hex, wrong signature lengths,
/// unknown keys, whitespace, control characters, empty segments, and more than 16 `v1=` entries.
pub fn parse_signature_header(
  header : String,
) -> ParsedSignatureHeader raise WebhookError {
  if header.length() == 0 {
    raise WebhookError::MalformedHeader(
      "X-Webhook-Signature header is missing or empty.",
    )
  }
  if header.length() > max_webhook_header_length {
    raise WebhookError::MalformedHeader(
      "X-Webhook-Signature header exceeds maximum length.",
    )
  }
  for i = 0; i < header.length(); i = i + 1 {
    let c = header[i].to_int()
    if c < 0x21 || c > 0x7e {
      raise WebhookError::MalformedHeader(
        "X-Webhook-Signature header contains whitespace, control chars, or non-ASCII bytes.",
      )
    }
  }
  let mut timestamp : Int64? = None
  let signatures : Array[String] = []
  for seg_view in header.split(",") {
    let seg = seg_view.to_owned()
    if seg.length() == 0 {
      raise WebhookError::MalformedHeader(
        "X-Webhook-Signature contains an empty segment.",
      )
    }
    let (key, val) = match seg.split_once("=") {
      Some((k, v)) => (k.to_owned(), v.to_owned())
      None =>
        raise WebhookError::MalformedHeader(
          "X-Webhook-Signature segment is missing '='.",
        )
    }
    if key.length() == 0 || val.length() == 0 || val.contains("=") {
      raise WebhookError::MalformedHeader(
        "X-Webhook-Signature segment is malformed.",
      )
    }
    if key == "t" {
      if timestamp is Some(_) {
        raise WebhookError::MalformedHeader(
          "X-Webhook-Signature must contain exactly one 't=' timestamp.",
        )
      }
      match parse_positive_timestamp(val) {
        Some(ts) => timestamp = Some(ts)
        None =>
          raise WebhookError::MalformedHeader(
            "X-Webhook-Signature 't=' must be a strictly positive canonical Unix timestamp.",
          )
      }
    } else if key == "v1" {
      if !is_lower_hex64(val) {
        raise WebhookError::MalformedHeader(
          "X-Webhook-Signature 'v1=' must be 64 lowercase hexadecimal characters.",
        )
      }
      if signatures.length() >= max_webhook_signatures {
        raise WebhookError::MalformedHeader(
          "X-Webhook-Signature exceeds maximum allowed 'v1=' entries.",
        )
      }
      signatures.push(val)
    } else {
      raise WebhookError::MalformedHeader(
        "X-Webhook-Signature contains an unsupported key.",
      )
    }
  }
  let ts = match timestamp {
    Some(t) => t
    None =>
      raise WebhookError::MalformedHeader(
        "X-Webhook-Signature is missing 't='.",
      )
  }
  if signatures.length() == 0 {
    raise WebhookError::MalformedHeader(
      "X-Webhook-Signature is missing at least one 'v1=' signature.",
    )
  }
  { timestamp: ts, signatures, }
}

///|
fn build_signed_webhook_bytes(timestamp : Int64, raw_body : Bytes) -> Bytes {
  let prefix = @utf8.encode(timestamp.to_string() + ".")
  let total = prefix.length() + raw_body.length()
  let out : FixedArray[Byte] = FixedArray::make(total, b'\x00')
  for i = 0; i < prefix.length(); i = i + 1 {
    out[i] = prefix[i]
  }
  for i = 0; i < raw_body.length(); i = i + 1 {
    out[prefix.length() + i] = raw_body[i]
  }
  Bytes::from_array(out)
}

///|
/// Computes a lowercase hex HMAC-SHA256 webhook signature (`v1` value) for `{t}.{raw_body}`.
pub fn sign_webhook_payload(
  secret : String,
  timestamp : Int64,
  raw_body : Bytes,
) -> String raise WebhookError {
  validate_webhook_secret(secret)
  if timestamp <= 0L {
    raise WebhookError::Configuration(
      "webhook signing timestamp must be strictly positive.",
    )
  }
  let payload = build_signed_webhook_bytes(timestamp, raw_body)
  hmac_sha256_hex(@utf8.encode(secret), payload)
}

///|
/// Builds a canonical `X-Webhook-Signature` header for testing or server-side simulation,
/// optionally appending a second rotated `v1=` signature.
pub fn build_webhook_signature_header(
  primary_secret : String,
  timestamp : Int64,
  raw_body : Bytes,
  secondary_secret~ : String? = None,
) -> String raise WebhookError {
  let primary = sign_webhook_payload(primary_secret, timestamp, raw_body)
  match secondary_secret {
    Some(sec) => {
      let secondary = sign_webhook_payload(sec, timestamp, raw_body)
      "t=" + timestamp.to_string() + ",v1=" + primary + ",v1=" + secondary
    }
    None => "t=" + timestamp.to_string() + ",v1=" + primary
  }
}

///|
/// Constant-time Paymos webhook signature verifier supporting primary + optional rotated
/// previous `whsec_*` secret and replay window enforcement (`0..=86400` seconds).
///
/// `Show` output unconditionally redacts all configured secrets.
#derive(Eq)
pub struct WebhookVerifier {
  priv primary_secret : String
  priv previous_secret : String?
  priv tolerance_seconds : Int64
  priv max_body_bytes : Int32
}

///|
pub impl Show for WebhookVerifier with fn output(self, logger) {
  logger.write_string("WebhookVerifier(primary_secret=")
  logger.write_string(redacted)
  logger.write_string(", previous_secret=")
  match self.previous_secret {
    Some(_) => logger.write_string("Some(" + redacted + ")")
    None => logger.write_string("None")
  }
  logger.write_string(", tolerance_seconds=")
  logger.write_string(self.tolerance_seconds.to_string())
  logger.write_string(", max_body_bytes=")
  logger.write_string(self.max_body_bytes.to_string())
  logger.write_string(")")
}

///|
pub impl Debug for WebhookVerifier with fn to_repr(self) {
  Repr(Show::to_string(self))
}

///|
/// Creates a new `WebhookVerifier` with the default 300-second replay window and 1 MiB body cap.
pub fn WebhookVerifier::new(
  primary_secret : String,
) -> WebhookVerifier raise WebhookError {
  validate_webhook_secret(primary_secret)
  {
    primary_secret,
    previous_secret: None,
    tolerance_seconds: default_tolerance_seconds,
    max_body_bytes: default_max_body_bytes,
  }
}

///|
/// Configures an optional rotated previous `whsec_*` secret for zero-downtime secret rotation.
pub fn WebhookVerifier::with_previous_secret(
  self : WebhookVerifier,
  previous_secret : String,
) -> WebhookVerifier raise WebhookError {
  validate_webhook_secret(previous_secret)
  {
    primary_secret: self.primary_secret,
    previous_secret: Some(previous_secret),
    tolerance_seconds: self.tolerance_seconds,
    max_body_bytes: self.max_body_bytes,
  }
}

///|
/// Sets the allowed replay tolerance window in seconds (`0..=86400`).
pub fn WebhookVerifier::with_tolerance_seconds(
  self : WebhookVerifier,
  tolerance_seconds : Int64,
) -> WebhookVerifier raise WebhookError {
  if tolerance_seconds < 0L || tolerance_seconds > max_tolerance_seconds {
    raise WebhookError::Configuration(
      "replay tolerance must be between 0 and 86400 seconds.",
    )
  }
  {
    primary_secret: self.primary_secret,
    previous_secret: self.previous_secret,
    tolerance_seconds,
    max_body_bytes: self.max_body_bytes,
  }
}

///|
/// Sets the maximum allowed raw webhook payload size in bytes (`1..=10485760`).
pub fn WebhookVerifier::with_max_body_bytes(
  self : WebhookVerifier,
  max_body_bytes : Int32,
) -> WebhookVerifier raise WebhookError {
  if max_body_bytes <= 0 || max_body_bytes > max_allowed_body_bytes {
    raise WebhookError::Configuration(
      "max_body_bytes must be between 1 and 10485760.",
    )
  }
  {
    primary_secret: self.primary_secret,
    previous_secret: self.previous_secret,
    tolerance_seconds: self.tolerance_seconds,
    max_body_bytes,
  }
}

///|
fn abs_diff_i64(a : Int64, b : Int64) -> Int64 {
  if a >= b {
    a - b
  } else {
    b - a
  }
}

///|
/// Verifies `X-Webhook-Signature` against the exact raw UTF-8 body bytes at `now_unix`.
///
/// Evaluates EVERY configured secret against EVERY `v1=` signature in constant time
/// without early exit.
pub fn WebhookVerifier::verify_at(
  self : WebhookVerifier,
  signature_header : String,
  raw_body : Bytes,
  now_unix : Int64,
) -> VerifiedSignature raise WebhookError {
  if raw_body.length() > self.max_body_bytes {
    raise WebhookError::PayloadTooLarge
  }
  if now_unix < 0L {
    raise WebhookError::InvalidClock
  }
  let parsed = parse_signature_header(signature_header)
  let skew_seconds = abs_diff_i64(now_unix, parsed.timestamp)
  if skew_seconds > self.tolerance_seconds {
    raise WebhookError::TimestampOutsideTolerance(
      timestamp=parsed.timestamp,
      skew_seconds~,
    )
  }
  let signed_payload = build_signed_webhook_bytes(parsed.timestamp, raw_body)

  // Always iterate through EVERY (secret, v1) pair with zero early exit and
  // branchless first-match tracking.
  let mut any_matched = 0
  let mut matched_idx = -1
  let mut matched_prev = 0

  let primary_expected = @utf8.encode(
    hmac_sha256_hex(@utf8.encode(self.primary_secret), signed_payload),
  )
  for idx = 0; idx < parsed.signatures.length(); idx = idx + 1 {
    let eq_bit = constant_time_eq_bit(
      @utf8.encode(parsed.signatures[idx]),
      primary_expected,
    )
    let is_first = eq_bit & (1 - any_matched)
    let mask = -is_first
    matched_idx = (matched_idx & mask.lnot()) | (idx & mask)
    matched_prev = matched_prev & mask.lnot()
    any_matched = any_matched | eq_bit
  }

  match self.previous_secret {
    Some(prev) => {
      let prev_expected = @utf8.encode(
        hmac_sha256_hex(@utf8.encode(prev), signed_payload),
      )
      for idx = 0; idx < parsed.signatures.length(); idx = idx + 1 {
        let eq_bit = constant_time_eq_bit(
          @utf8.encode(parsed.signatures[idx]),
          prev_expected,
        )
        let is_first = eq_bit & (1 - any_matched)
        let mask = -is_first
        matched_idx = (matched_idx & mask.lnot()) | (idx & mask)
        matched_prev = (matched_prev & mask.lnot()) | (1 & mask)
        any_matched = any_matched | eq_bit
      }
    }
    None => ()
  }

  if any_matched == 0 {
    raise WebhookError::SignatureMismatch
  }
  {
    timestamp: parsed.timestamp,
    matched_signature_index: matched_idx,
    matched_previous_secret: matched_prev != 0,
    signature_count: parsed.signatures.length(),
    skew_seconds,
  }
}

///|
/// Verifies `X-Webhook-Signature` from a raw HTTP header list (enforcing RFC 9110 header
/// name syntax and rejecting forbidden aliases and duplicate signature headers).
pub fn WebhookVerifier::verify_headers_at(
  self : WebhookVerifier,
  headers : Array[(String, String)],
  raw_body : Bytes,
  now_unix : Int64,
) -> VerifiedSignature raise WebhookError {
  let header_val = extract_webhook_signature_header(headers)
  self.verify_at(header_val, raw_body, now_unix)
}

///|
fn decode_verified_event(
  raw_body : Bytes,
  strict_types : Bool,
) -> WebhookEvent raise WebhookError {
  let raw_str = @utf8.decode(raw_body) catch {
    _ =>
      raise WebhookError::InvalidPayload("webhook payload must be valid UTF-8.")
  }
  let parsed = @json.parse(raw_str, preserve_number_repr=true) catch {
    _ =>
      raise WebhookError::InvalidPayload(
        "webhook payload is not a valid JSON object.",
      )
  }
  let obj = match parsed {
    Json::Object(m) => m
    _ =>
      raise WebhookError::InvalidPayload(
        "webhook payload root must be a JSON object.",
      )
  }
  let event_id = match obj.get("event_id") {
    Some(Json::String(s)) if s.trim().length() > 0 && !has_control_chars(s) => s
    _ =>
      raise WebhookError::InvalidPayload(
        "webhook envelope missing valid string 'event_id'.",
      )
  }
  let event_type = match obj.get("event_type") {
    Some(Json::String(s)) if s.trim().length() > 0 && !has_control_chars(s) => s
    _ =>
      raise WebhookError::InvalidPayload(
        "webhook envelope missing valid string 'event_type'.",
      )
  }
  let known_event_type = WebhookEventType::from_wire(event_type)
  if strict_types && known_event_type is None {
    raise WebhookError::UnknownEventType
  }
  let version = match obj.get("version") {
    Some(v) =>
      match json_exact_int64(v) {
        Some(n) if n >= 1L && n <= 2147483647L => n.to_int()
        _ =>
          raise WebhookError::InvalidPayload(
            "webhook envelope missing positive integer 'version'.",
          )
      }
    None =>
      raise WebhookError::InvalidPayload(
        "webhook envelope missing positive integer 'version'.",
      )
  }
  let occurred_at = match obj.get("occurred_at") {
    Some(v) =>
      match json_exact_int64(v) {
        Some(ts) if ts >= 0L => ts
        _ =>
          raise WebhookError::InvalidPayload(
            "webhook envelope missing non-negative integer 'occurred_at'.",
          )
      }
    None =>
      raise WebhookError::InvalidPayload(
        "webhook envelope missing non-negative integer 'occurred_at'.",
      )
  }
  let data = match obj.get("data") {
    Some(Json::Object(d)) => d
    _ =>
      raise WebhookError::InvalidPayload(
        "webhook envelope missing JSON object 'data'.",
      )
  }
  { event_id, event_type, known_event_type, version, occurred_at, data, }
}

///|
/// Verifies `X-Webhook-Signature` FIRST, then decodes the canonical Paymos webhook event envelope.
pub fn WebhookVerifier::parse_webhook_event(
  self : WebhookVerifier,
  signature_header : String,
  raw_body : Bytes,
  now_unix : Int64,
) -> WebhookEvent raise WebhookError {
  ignore(self.verify_at(signature_header, raw_body, now_unix))
  decode_verified_event(raw_body, false)
}

///|
/// Verifies `X-Webhook-Signature` FIRST, then decodes and enforces that `event_type` is one
/// of the 18 canonical `WebhookEventType` variants.
pub fn WebhookVerifier::parse_webhook_event_strict(
  self : WebhookVerifier,
  signature_header : String,
  raw_body : Bytes,
  now_unix : Int64,
) -> WebhookEvent raise WebhookError {
  ignore(self.verify_at(signature_header, raw_body, now_unix))
  decode_verified_event(raw_body, true)
}

///|
/// Extracts `X-Webhook-Signature` from raw HTTP headers (enforcing RFC 9110 syntax),
/// verifies it in constant time, and decodes the canonical webhook envelope.
pub fn WebhookVerifier::parse_webhook_headers_strict(
  self : WebhookVerifier,
  headers : Array[(String, String)],
  raw_body : Bytes,
  now_unix : Int64,
) -> WebhookEvent raise WebhookError {
  let sig = extract_webhook_signature_header(headers)
  self.parse_webhook_event_strict(sig, raw_body, now_unix)
}
