///|
/// Canonical Paymos Merchant API v1 request signer, RFC 3986 sorted query
/// canonicalizer, route-vs-role/environment enforcer, and `GET /v1/time` validator.
///
/// Enforces:
/// - Single locked host `https://api.paymos.io` (both Production and Sandbox).
/// - Strict lowercase credential pairing (`pk_live_*`/`rk_live_*` + `sk_live_*`,
///   `pk_test_*`/`rk_test_*` + `sk_test_*`) and explicit rejection of `wgt_*`.
/// - Route-vs-role and environment checks on BOTH raw AND percent-decoded lowercase paths:
///   - Refuses `/v1/time` (anonymous unsigned endpoint) regardless of HTTP method or casing.
///   - Requires `rk_*` (Payout key) on `/v1/balances*`, `/v1/withdrawals*`, `/v1/sandbox/withdrawals*`.
///   - Requires `pk_*` (Payment key) on `/v1/invoices*`, `/v1/payment-channels*`,
///     `/v1/payment-channel-deposits*`, `/v1/refunds*`, and other `/v1/*` payment routes.
///   - Requires `*_test_*` on `/v1/sandbox/*`.
/// - Empty request body hashes to `""` (NEVER `sha256("")`).

///|
/// Minimum accepted Unix timestamp returned by `GET /v1/time`.
pub let min_server_time_seconds : Int64 = 1L

///|
/// Maximum accepted Unix timestamp returned by `GET /v1/time` (`2100-01-01T00:00:00Z`).
pub let max_server_time_seconds : Int64 = 4102444800L

///|
/// Maximum accepted request signing timestamp (`9999-12-31T23:59:59Z`).
pub let max_request_timestamp_seconds : Int64 = 253402300799L

///|
let max_credential_length : Int32 = 256

///|
let max_api_path_length : Int32 = 2048

///|
let max_path_decode_passes : Int32 = 6

///|
/// Functional role of a Paymos Merchant API key.
#derive(Eq, Debug)
pub(all) enum KeyRole {
  /// Payment key (`pk_live_*` / `pk_test_*`) for invoices, payment channels, and refunds.
  Payment
  /// Payout key (`rk_live_*` / `rk_test_*`) for balances and withdrawals.
  Payout
}

///|
/// Environment selected by a Paymos API key or secret prefix on `https://api.paymos.io`.
#derive(Eq, Debug)
pub(all) enum KeyEnvironment {
  /// Production credentials (`pk_live_*`, `rk_live_*`, `sk_live_*`).
  Live
  /// Sandbox credentials (`pk_test_*`, `rk_test_*`, `sk_test_*`).
  Test
}

///|
/// Classification of a validated Paymos API key.
#derive(Eq, Debug)
pub(all) struct ApiKeyInfo {
  role : KeyRole
  environment : KeyEnvironment
}

///|
/// Authentication requirement of a Paymos Merchant API endpoint.
#derive(Eq, Debug)
pub(all) enum EndpointAuth {
  /// Anonymous unsigned endpoint (`/v1/time`).
  Unsigned
  /// Requires a Payment key (`pk_live_*` or `pk_test_*`).
  Payment
  /// Requires a Payout key (`rk_live_*` or `rk_test_*`).
  Payout
}

///|
/// Errors produced by API credential validation, request signing, or `GET /v1/time` parsing.
#derive(Eq, Debug)
pub(all) suberror AuthError {
  InvalidApiKey(String)
  InvalidApiSecret(String)
  EnvironmentMismatch
  InvalidKeyRole(expected~ : KeyRole, actual~ : KeyRole)
  SandboxRequiresTestKey
  UnsignedEndpointViolation
  InvalidMethod
  InvalidPath(String)
  InvalidQuery(String)
  InvalidBody(String)
  InvalidTimestamp(String)
  InvalidServerTime(String)
}

///|
/// Validated Paymos Merchant API credential pair (`pk_*`/`rk_*` + matching `sk_*`).
///
/// `Show` output is unconditionally redacted.
#derive(Eq)
pub struct ApiCredentials {
  priv api_key : String
  priv api_secret : String
  priv info : ApiKeyInfo
}

///|
pub impl Show for ApiCredentials with fn output(self, logger) {
  logger.write_string("ApiCredentials(api_key=")
  logger.write_string(redacted)
  logger.write_string(", api_secret=")
  logger.write_string(redacted)
  logger.write_string(", role=")
  logger.write_string(
    match self.info.role {
      KeyRole::Payment => "Payment"
      KeyRole::Payout => "Payout"
    },
  )
  logger.write_string(", environment=")
  logger.write_string(
    match self.info.environment {
      KeyEnvironment::Live => "Live"
      KeyEnvironment::Test => "Test"
    },
  )
  logger.write_string(")")
}

///|
pub impl Debug for ApiCredentials with fn to_repr(self) {
  Repr(Show::to_string(self))
}

///|
/// Classifies and validates a canonical Paymos API key (`pk_live_*`, `pk_test_*`,
/// `rk_live_*`, or `rk_test_*`). Explicitly rejects `wgt_*` widget keys.
pub fn validate_api_key(api_key : String) -> ApiKeyInfo raise AuthError {
  if api_key.length() == 0 {
    raise AuthError::InvalidApiKey("api_key must be non-empty.")
  }
  if api_key.length() > max_credential_length {
    raise AuthError::InvalidApiKey("api_key exceeds maximum allowed length.")
  }
  for i = 0; i < api_key.length(); i = i + 1 {
    let c = api_key[i].to_int()
    if c < 0x21 || c > 0x7e || c == 0x3a {
      raise AuthError::InvalidApiKey(
        "api_key must be printable ASCII without whitespace, control characters, or ':'.",
      )
    }
  }
  if api_key.has_prefix("wgt_") {
    raise AuthError::InvalidApiKey(
      "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests.",
    )
  }
  match api_key.strip_prefix("pk_live_") {
    Some(rest) if rest.length() > 0 =>
      return { role: KeyRole::Payment, environment: KeyEnvironment::Live, }
    _ => ()
  }
  match api_key.strip_prefix("pk_test_") {
    Some(rest) if rest.length() > 0 =>
      return { role: KeyRole::Payment, environment: KeyEnvironment::Test, }
    _ => ()
  }
  match api_key.strip_prefix("rk_live_") {
    Some(rest) if rest.length() > 0 =>
      return { role: KeyRole::Payout, environment: KeyEnvironment::Live, }
    _ => ()
  }
  match api_key.strip_prefix("rk_test_") {
    Some(rest) if rest.length() > 0 =>
      return { role: KeyRole::Payout, environment: KeyEnvironment::Test, }
    _ => ()
  }
  raise AuthError::InvalidApiKey(
    "api_key must start with pk_live_, pk_test_, rk_live_, or rk_test_ followed by a non-empty suffix.",
  )
}

///|
/// Validates a canonical Paymos API secret (`sk_live_*` or `sk_test_*`, used with both
/// `pk_*` and `rk_*` keys).
pub fn validate_api_secret(
  api_secret : String,
) -> KeyEnvironment raise AuthError {
  if api_secret.length() == 0 {
    raise AuthError::InvalidApiSecret("api_secret must be non-empty.")
  }
  if api_secret.length() > max_credential_length {
    raise AuthError::InvalidApiSecret(
      "api_secret exceeds maximum allowed length.",
    )
  }
  for i = 0; i < api_secret.length(); i = i + 1 {
    let c = api_secret[i].to_int()
    if c < 0x21 || c > 0x7e {
      raise AuthError::InvalidApiSecret(
        "api_secret must be printable non-whitespace ASCII without control characters.",
      )
    }
  }
  match api_secret.strip_prefix("sk_live_") {
    Some(rest) if rest.length() > 0 => return KeyEnvironment::Live
    _ => ()
  }
  match api_secret.strip_prefix("sk_test_") {
    Some(rest) if rest.length() > 0 => return KeyEnvironment::Test
    _ => ()
  }
  raise AuthError::InvalidApiSecret(
    "api_secret must start with sk_live_ or sk_test_ followed by a non-empty suffix.",
  )
}

///|
/// Creates a validated credential pair, enforcing matching `live`/`test` environments.
pub fn ApiCredentials::new(
  api_key : String,
  api_secret : String,
) -> ApiCredentials raise AuthError {
  let info = validate_api_key(api_key)
  let secret_env = validate_api_secret(api_secret)
  if info.environment != secret_env {
    raise AuthError::EnvironmentMismatch
  }
  { api_key, api_secret, info, }
}

///|
/// Returns the validated key role (`Payment` or `Payout`).
pub fn ApiCredentials::role(self : ApiCredentials) -> KeyRole {
  self.info.role
}

///|
/// Returns the validated key environment (`Live` or `Test`).
pub fn ApiCredentials::environment(self : ApiCredentials) -> KeyEnvironment {
  self.info.environment
}

///|
/// Returns the validated `ApiKeyInfo`.
pub fn ApiCredentials::info(self : ApiCredentials) -> ApiKeyInfo {
  self.info
}

///|
/// Encodes and sorts query parameters per the Paymos SDK contract: RFC 3986
/// percent-encoding is applied BEFORE lexicographic sorting by encoded `(key, value)`
/// pairs, with a leading `?` included when non-empty.
pub fn build_canonical_query(
  pairs : Array[(String, String)],
) -> String raise AuthError {
  if pairs.length() == 0 {
    return ""
  }
  let encoded : Array[(String, String)] = Array(capacity=pairs.length())
  for pair in pairs {
    let (k, v) = pair
    if k.length() == 0 || has_control_chars(k) || has_unpaired_surrogate(k) {
      raise AuthError::InvalidQuery(
        "query parameter keys must be non-empty without control characters.",
      )
    }
    if v.length() == 0 || has_control_chars(v) || has_unpaired_surrogate(v) {
      raise AuthError::InvalidQuery(
        "query parameter values must be non-empty without control characters.",
      )
    }
    if contains_embedded_key_prefix(k) || contains_embedded_key_prefix(v) {
      raise AuthError::InvalidQuery(
        "query parameters must not contain Paymos credential prefixes.",
      )
    }
    encoded.push((rfc3986_encode(k), rfc3986_encode(v)))
  }
  encoded.sort_by(fn(a, b) {
    let kc = a.0.lexical_compare(b.0)
    if kc != 0 {
      kc
    } else {
      a.1.lexical_compare(b.1)
    }
  })
  let sb = StringBuilder::StringBuilder()
  sb.write_char('?')
  for i = 0; i < encoded.length(); i = i + 1 {
    if i > 0 {
      sb.write_char('&')
    }
    sb.write_string(encoded[i].0)
    sb.write_char('=')
    sb.write_string(encoded[i].1)
  }
  sb.to_string()
}

///|
fn percent_decode_best_effort_once(s : String) -> (String, Bool) {
  let raw = @utf8.encode(s)
  let len = raw.length()
  let out : Array[Byte] = Array(capacity=len)
  let mut changed = false
  let mut i = 0
  while i < len {
    if raw[i] == b'%' && i + 2 < len {
      match (hex_nibble(raw[i + 1].to_int()), hex_nibble(raw[i + 2].to_int())) {
        (Some(hi), Some(lo)) => {
          out.push(((hi << 4) | lo).to_byte())
          changed = true
          i = i + 3
        }
        _ => {
          out.push(raw[i])
          i = i + 1
        }
      }
    } else {
      out.push(raw[i])
      i = i + 1
    }
  }
  if !changed {
    return (s, false)
  }
  (@utf8.decode_lossy(Bytes::from_array(out)), true)
}

///|
/// Validates and normalizes a raw pre-encoded query string (`""`, `"?"`, `"a=1"`, or `"?a=1"`).
pub fn normalize_raw_query(query : String) -> String raise AuthError {
  if query.length() == 0 || query == "?" {
    return ""
  }
  let body = match query.strip_prefix("?") {
    Some(rest) => rest.to_owned()
    None => query
  }
  if body.length() == 0 {
    return ""
  }
  if body.has_prefix("?") {
    raise AuthError::InvalidQuery("query must not start with '??'.")
  }
  for i = 0; i < body.length(); i = i + 1 {
    let c = body[i].to_int()
    if c < 0x21 || c > 0x7e || c == 0x23 {
      raise AuthError::InvalidQuery(
        "query must contain only printable non-whitespace ASCII without '#'.",
      )
    }
  }
  if contains_embedded_key_prefix(body) {
    raise AuthError::InvalidQuery(
      "query must not contain Paymos credential prefixes.",
    )
  }
  let mut cur = body
  for _p = 0; _p < max_path_decode_passes; _p = _p + 1 {
    if !cur.contains("%") {
      break
    }
    let (decoded, changed) = percent_decode_best_effort_once(cur)
    if !changed {
      break
    }
    if has_control_chars(decoded) {
      raise AuthError::InvalidQuery(
        "query must not contain percent-encoded control characters.",
      )
    }
    if contains_embedded_key_prefix(decoded) {
      raise AuthError::InvalidQuery(
        "query must not contain percent-encoded Paymos credential prefixes.",
      )
    }
    cur = decoded
  }
  let (_, still_changing) = percent_decode_best_effort_once(cur)
  if still_changing {
    raise AuthError::InvalidQuery(
      "query contains deeply nested percent-encoding.",
    )
  }
  "?" + body
}

///|
fn has_malformed_or_forbidden_path_percent(s : String) -> Bool {
  let len = s.length()
  for i = 0; i < len; i = i + 1 {
    if s[i].to_int() == 0x25 {
      if i + 2 >= len {
        return true
      }
      match (hex_nibble(s[i + 1].to_int()), hex_nibble(s[i + 2].to_int())) {
        (Some(hi), Some(lo)) => {
          let b = (hi << 4) | lo
          // Reject percent-encoded '.', '/', '%', ';', '\', '?', '#', C0 controls, and DEL.
          if b == 0x2e ||
            b == 0x2f ||
            b == 0x25 ||
            b == 0x3b ||
            b == 0x5c ||
            b == 0x3f ||
            b == 0x23 ||
            b <= 0x1f ||
            b == 0x7f {
            return true
          }
        }
        _ => return true
      }
    }
  }
  false
}

///|
fn percent_decode_path_once(s : String) -> (String, Bool) raise AuthError {
  let raw = @utf8.encode(s)
  let len = raw.length()
  let out : Array[Byte] = Array(capacity=len)
  let mut changed = false
  let mut i = 0
  while i < len {
    if raw[i] == b'%' {
      if i + 2 >= len {
        raise AuthError::InvalidPath("malformed percent-escape in path.")
      }
      match (hex_nibble(raw[i + 1].to_int()), hex_nibble(raw[i + 2].to_int())) {
        (Some(hi), Some(lo)) => {
          out.push(((hi << 4) | lo).to_byte())
          changed = true
          i = i + 3
        }
        _ => raise AuthError::InvalidPath("malformed percent-escape in path.")
      }
    } else {
      out.push(raw[i])
      i = i + 1
    }
  }
  if !changed {
    return (s, false)
  }
  let decoded = @utf8.decode(Bytes::from_array(out)) catch {
    _ => raise AuthError::InvalidPath("invalid UTF-8 percent-escape in path.")
  }
  (decoded, true)
}

///|
fn check_single_path_form(candidate : String) -> Unit raise AuthError {
  if candidate.length() == 0 ||
    candidate.length() > max_api_path_length ||
    !candidate.has_prefix("/") ||
    candidate.has_suffix("/") ||
    candidate.contains("//") {
    raise AuthError::InvalidPath(
      "request path must be a canonical /v1/... route without trailing '/' or '//'.",
    )
  }
  for i = 0; i < candidate.length(); i = i + 1 {
    let c = candidate[i].to_int()
    if c <= 0x20 ||
      c >= 0x7f ||
      c == 0x3b ||
      c == 0x3f ||
      c == 0x23 ||
      c == 0x5c ||
      c == 0x3c ||
      c == 0x3e ||
      c == 0x22 ||
      c == 0x27 ||
      c == 0x60 {
      raise AuthError::InvalidPath(
        "request path contains disallowed characters.",
      )
    }
  }
  for seg in candidate.split("/") {
    let seg_str = seg.to_owned()
    if seg_str == "." || seg_str == ".." {
      raise AuthError::InvalidPath(
        "request path must not contain '.' or '..' segments.",
      )
    }
  }
  if contains_embedded_key_prefix(candidate) {
    raise AuthError::InvalidPath(
      "request path must not contain embedded Paymos credential prefixes.",
    )
  }
  let lower = ascii_to_lower(candidate)
  if !lower.has_prefix("/v1/") || lower.length() <= 4 {
    raise AuthError::InvalidPath("request path must start with /v1/.")
  }
}

///|
fn validate_and_decode_api_path_passes(
  path : String,
) -> Array[String] raise AuthError {
  if has_unpaired_surrogate(path) ||
    has_malformed_or_forbidden_path_percent(path) {
    raise AuthError::InvalidPath(
      "request path contains disallowed or malformed percent-encoding.",
    )
  }
  check_single_path_form(path)
  let passes : Array[String] = [path]
  let mut cur = path
  for _p = 0; _p < max_path_decode_passes; _p = _p + 1 {
    if !cur.contains("%") {
      break
    }
    if has_malformed_or_forbidden_path_percent(cur) {
      raise AuthError::InvalidPath(
        "request path contains disallowed or malformed percent-encoding.",
      )
    }
    let (decoded, changed) = percent_decode_path_once(cur)
    if !changed {
      break
    }
    check_single_path_form(decoded)
    passes.push(decoded)
    cur = decoded
  }
  if cur.contains("%") {
    raise AuthError::InvalidPath(
      "request path contains deeply nested percent-encoding.",
    )
  }
  passes
}

///|
fn matches_route_prefix(lower_path : String, prefix : String) -> Bool {
  lower_path == prefix || lower_path.has_prefix(prefix + "/")
}

///|
fn strip_matrix_params_from_path(path : String) -> String {
  if !path.contains(";") {
    return path
  }
  let sb = StringBuilder::StringBuilder(capacity=path.length())
  let mut first = true
  for seg in path.split("/") {
    if !first {
      sb.write_char('/')
    }
    first = false
    let s = seg.to_owned()
    match s.find(";") {
      Some(idx) => sb.write_string(s.unsafe_substring(start=0, end=idx))
      None => sb.write_string(s)
    }
  }
  sb.to_string()
}

///|
fn classify_single_path(path : String) -> (EndpointAuth, Bool) {
  let clean = strip_matrix_params_from_path(path)
  let mut trimmed = clean
  while trimmed.length() > 1 && trimmed.has_suffix("/") {
    trimmed = trimmed.unsafe_substring(start=0, end=trimmed.length() - 1)
  }
  let lower = ascii_to_lower(trimmed)
  if matches_route_prefix(lower, "/v1/time") {
    return (EndpointAuth::Unsigned, false)
  }
  if matches_route_prefix(lower, "/v1/balances") ||
    matches_route_prefix(lower, "/v1/withdrawals") {
    return (EndpointAuth::Payout, false)
  }
  if matches_route_prefix(lower, "/v1/sandbox/withdrawals") {
    return (EndpointAuth::Payout, true)
  }
  if matches_route_prefix(lower, "/v1/sandbox") {
    return (EndpointAuth::Payment, true)
  }
  (EndpointAuth::Payment, false)
}

///|
fn merge_endpoint_auth(a : EndpointAuth, b : EndpointAuth) -> EndpointAuth {
  match (a, b) {
    (EndpointAuth::Unsigned, _) | (_, EndpointAuth::Unsigned) =>
      EndpointAuth::Unsigned
    (EndpointAuth::Payout, _) | (_, EndpointAuth::Payout) =>
      EndpointAuth::Payout
    _ => EndpointAuth::Payment
  }
}

///|
/// Determines the canonical authentication requirement and sandbox flag for a Merchant API route
/// across BOTH raw and iteratively percent-decoded lowercase path forms, merging strictly
/// (`Unsigned` > `Payout` > `Payment`, and `is_sandbox = any_pass_is_sandbox`).
pub fn endpoint_auth_for_path(
  _method : String,
  path : String,
) -> (EndpointAuth, Bool) {
  let (initial_auth, initial_sandbox) = classify_single_path(path)
  let mut merged_auth = initial_auth
  let mut merged_sandbox = initial_sandbox
  let mut cur = path
  for _p = 0; _p < max_path_decode_passes; _p = _p + 1 {
    if !cur.contains("%") {
      break
    }
    let (decoded, changed) = percent_decode_best_effort_once(cur)
    if !changed {
      break
    }
    let (pass_auth, pass_sandbox) = classify_single_path(decoded)
    merged_auth = merge_endpoint_auth(merged_auth, pass_auth)
    if pass_sandbox {
      merged_sandbox = true
    }
    cur = decoded
  }
  (merged_auth, merged_sandbox)
}

///|
fn enforce_endpoint_scope_on_passes(
  creds : ApiCredentials,
  upper_method : String,
  passes : Array[String],
) -> Unit raise AuthError {
  for candidate in passes {
    let (required_auth, is_sandbox) = endpoint_auth_for_path(
      upper_method, candidate,
    )
    match required_auth {
      EndpointAuth::Unsigned => raise AuthError::UnsignedEndpointViolation
      EndpointAuth::Payment =>
        if creds.role() != KeyRole::Payment {
          raise AuthError::InvalidKeyRole(
            expected=KeyRole::Payment,
            actual=creds.role(),
          )
        }
      EndpointAuth::Payout =>
        if creds.role() != KeyRole::Payout {
          raise AuthError::InvalidKeyRole(
            expected=KeyRole::Payout,
            actual=creds.role(),
          )
        }
    }
    if is_sandbox && creds.environment() != KeyEnvironment::Test {
      raise AuthError::SandboxRequiresTestKey
    }
  }
}

///|
/// Signed request metadata and canonical headers produced by `sign_request`.
///
/// `Show` output redacts the `authorization` and `signature` fields.
#derive(Eq)
pub struct SignedRequest {
  method_name : String
  path : String
  query : String
  timestamp : String
  body_hash : String
  string_to_sign : String
  signature : String
  authorization : String
}

///|
pub impl Show for SignedRequest with fn output(self, logger) {
  logger.write_string("SignedRequest(method=")
  logger.write_string(self.method_name)
  logger.write_string(", path=")
  logger.write_string(self.path)
  logger.write_string(", query=")
  logger.write_string(redact_secrets(self.query))
  logger.write_string(", timestamp=")
  logger.write_string(self.timestamp)
  logger.write_string(", body_hash=")
  logger.write_string(self.body_hash)
  logger.write_string(", authorization=")
  logger.write_string(redacted)
  logger.write_string(")")
}

///|
pub impl Debug for SignedRequest with fn to_repr(self) {
  Repr(Show::to_string(self))
}

///|
/// Returns the canonical Paymos authentication headers to attach to an HTTP request:
/// `Authorization` and `X-Request-Timestamp`.
pub fn SignedRequest::auth_headers(
  self : SignedRequest,
) -> Array[(String, String)] {
  [
    (authorization_header, self.authorization),
    (timestamp_header, self.timestamp),
  ]
}

///|
/// Signs a Paymos Merchant API v1 request using canonical HMAC-SHA256 over exact body bytes.
pub fn sign_request_bytes(
  creds : ApiCredentials,
  method_name : String,
  path : String,
  query : String,
  body : Bytes,
  timestamp_unix : Int64,
) -> SignedRequest raise AuthError {
  if method_name.length() == 0 {
    raise AuthError::InvalidMethod
  }
  for i = 0; i < method_name.length(); i = i + 1 {
    if !is_ascii_alpha(method_name[i].to_int()) {
      raise AuthError::InvalidMethod
    }
  }
  let path_passes = validate_and_decode_api_path_passes(path)
  if timestamp_unix <= 0L || timestamp_unix > max_request_timestamp_seconds {
    raise AuthError::InvalidTimestamp(
      "request timestamp must be between 1 and 253402300799 Unix seconds.",
    )
  }
  let upper_method = ascii_to_upper(method_name)
  enforce_endpoint_scope_on_passes(creds, upper_method, path_passes)

  let norm_query = normalize_raw_query(query)
  let ts_str = timestamp_unix.to_string()
  let body_hash = sha256_body_hash(body)
  let string_to_sign = ts_str +
    "\n" +
    upper_method +
    "\n" +
    path +
    "\n" +
    norm_query +
    "\n" +
    body_hash
  let signature = hmac_sha256_base64(
    @utf8.encode(creds.api_secret),
    @utf8.encode(string_to_sign),
  )
  let authorization = auth_scheme + " " + creds.api_key + ":" + signature
  {
    method_name: upper_method,
    path,
    query: norm_query,
    timestamp: ts_str,
    body_hash,
    string_to_sign,
    signature,
    authorization,
  }
}

///|
/// Signs a Paymos Merchant API v1 request using canonical HMAC-SHA256 over a UTF-8 body string.
pub fn sign_request(
  creds : ApiCredentials,
  method_name : String,
  path : String,
  query : String,
  body : String,
  timestamp_unix : Int64,
) -> SignedRequest raise AuthError {
  if has_unpaired_surrogate(body) {
    raise AuthError::InvalidBody(
      "request body must not contain unpaired UTF-16 surrogates.",
    )
  }
  sign_request_bytes(
    creds,
    method_name,
    path,
    query,
    @utf8.encode(body),
    timestamp_unix,
  )
}

///|
/// Returns the unsigned HTTP headers for anonymous `GET /v1/time` requests.
///
/// Guarantees neither `Authorization` nor `X-Request-Timestamp` is included.
pub fn unsigned_time_request_headers() -> Array[(String, String)] {
  [("Accept", "application/json"), ("User-Agent", user_agent)]
}

///|
fn json_exact_int64(val : Json) -> Int64? {
  match val {
    Json::Number(n, repr~) =>
      match repr {
        Some(raw) => {
          if raw.length() == 0 ||
            raw.contains(".") ||
            raw.contains("e") ||
            raw.contains("E") {
            return None
          }
          let mut neg = false
          let mut start = 0
          if raw[0].to_int() == 0x2d {
            neg = true
            start = 1
          }
          if start >= raw.length() {
            return None
          }
          let mut acc = 0L
          for i = start; i < raw.length(); i = i + 1 {
            let c = raw[i].to_int()
            if c < 0x30 || c > 0x39 {
              return None
            }
            let d = (c - 0x30).to_int64()
            if neg {
              if acc < -922337203685477580L ||
                (acc == -922337203685477580L && d > 8L) {
                return None
              }
              acc = acc * 10L - d
            } else {
              if acc > 922337203685477580L ||
                (acc == 922337203685477580L && d > 7L) {
                return None
              }
              acc = acc * 10L + d
            }
          }
          Some(acc)
        }
        None => {
          if n < -9223372036854775808.0 || n >= 9223372036854775808.0 {
            return None
          }
          let i = n.to_int64()
          if i.to_double() == n {
            Some(i)
          } else {
            None
          }
        }
      }
    _ => None
  }
}

///|
/// Parses and bounds-checks the JSON body returned by `GET /v1/time`:
/// `{"server_time": <int64>}`.
pub fn parse_server_time(raw_json : String) -> Int64 raise AuthError {
  let parsed : Json = @json.parse(raw_json, preserve_number_repr=true) catch {
    _ =>
      raise AuthError::InvalidServerTime(
        "GET /v1/time response must be a JSON object.",
      )
  }
  let map = match parsed {
    Json::Object(m) => m
    _ =>
      raise AuthError::InvalidServerTime(
        "GET /v1/time response must be a JSON object.",
      )
  }
  let val = match map.get("server_time") {
    Some(v) => v
    None =>
      raise AuthError::InvalidServerTime(
        "GET /v1/time response missing 'server_time'.",
      )
  }
  let ts = match json_exact_int64(val) {
    Some(t) => t
    None =>
      raise AuthError::InvalidServerTime(
        "GET /v1/time 'server_time' must be an exact 64-bit integer.",
      )
  }
  if ts < min_server_time_seconds || ts > max_server_time_seconds {
    raise AuthError::InvalidServerTime(
      "GET /v1/time 'server_time' is outside valid Unix timestamp bounds.",
    )
  }
  ts
}
