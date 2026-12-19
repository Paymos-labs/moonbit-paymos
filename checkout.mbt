///|
/// Strict Paymos Hosted Checkout URL and API base URL validator and builder.
///
/// Only two Hosted Checkout URL forms are accepted:
/// - `https://checkout.paymos.io/invoice/{invoice_id}`
/// - `https://pay.paymos.io/i/{invoice_id}`
///
/// Rejects userinfo (`@`), explicit ports (`:443`), trailing host dots, `?`, `#`,
/// `%`, `..`, backslashes, control characters, non-ASCII, and embedded key prefixes
/// (including `wgt_`).

///|
let max_checkout_url_len : Int32 = 2048

///|
let min_invoice_id_len : Int32 = 4

///|
let max_invoice_id_len : Int32 = 128

///|
let forbidden_url_key_prefixes : FixedArray[String] = [
  "sk_live_", "sk_test_", "rs_live_", "rs_test_", "pk_live_", "pk_test_", "rk_live_",
  "rk_test_", "whsec_", "wgt_",
]

///|
/// Errors returned when validating a Paymos invoice ID, Hosted Checkout URL, or API base URL.
#derive(Eq, Debug)
pub(all) suberror CheckoutError {
  InvalidLength(String)
  DisallowedCharacters(String)
  InvalidScheme
  DisallowedAuthority(String)
  MalformedHost(String)
  DisallowedHost(String)
  DisallowedUrlComponent(String)
  InvalidPath(String)
  InvalidInvoiceId(String)
  EmbeddedSecret
}

///|
/// Returns a stable machine-readable RFC 9457 error code for `CheckoutError`.
pub fn CheckoutError::code(self : CheckoutError) -> String {
  match self {
    CheckoutError::InvalidLength(_) => "invalid_length"
    CheckoutError::DisallowedCharacters(_) => "disallowed_characters"
    CheckoutError::InvalidScheme => "invalid_scheme"
    CheckoutError::DisallowedAuthority(_) => "disallowed_authority"
    CheckoutError::MalformedHost(_) => "malformed_host"
    CheckoutError::DisallowedHost(_) => "disallowed_host"
    CheckoutError::DisallowedUrlComponent(_) => "disallowed_url_component"
    CheckoutError::InvalidPath(_) => "invalid_path"
    CheckoutError::InvalidInvoiceId(_) => "invalid_invoice_id"
    CheckoutError::EmbeddedSecret => "embedded_secret_rejected"
  }
}

///|
/// Validated canonical Paymos Hosted Checkout URL.
#derive(Eq, Debug)
pub(all) struct ValidatedCheckoutUrl {
  url : String
  host : String
  path : String
  invoice_id : String
}

///|
fn contains_embedded_key_prefix(input : String) -> Bool {
  let lower = ascii_to_lower(input)
  for prefix in forbidden_url_key_prefixes {
    if lower.contains(prefix) {
      return true
    }
  }
  false
}

///|
fn is_ascii_alpha(c : Int32) -> Bool {
  (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)
}

///|
fn is_ascii_digit(c : Int32) -> Bool {
  c >= 0x30 && c <= 0x39
}

///|
fn is_ascii_alnum(c : Int32) -> Bool {
  is_ascii_alpha(c) || is_ascii_digit(c)
}

///|
fn validate_strict_ascii_url_chars(url : String) -> Unit raise CheckoutError {
  if url.length() == 0 || url.length() > max_checkout_url_len {
    raise CheckoutError::InvalidLength("URL must be between 1 and 2048 bytes.")
  }
  if has_unpaired_surrogate(url) {
    raise CheckoutError::DisallowedCharacters(
      "URL must not contain unpaired UTF-16 surrogates.",
    )
  }
  for i = 0; i < url.length(); i = i + 1 {
    let c = url[i].to_int()
    if c <= 0x20 ||
      c >= 0x7f ||
      c == 0x5c ||
      c == 0x3c ||
      c == 0x3e ||
      c == 0x22 ||
      c == 0x27 ||
      c == 0x60 {
      raise CheckoutError::DisallowedCharacters(
        "URL contains whitespace, control characters, quotes, backslashes, or non-ASCII bytes.",
      )
    }
  }
  if url.contains("%") {
    raise CheckoutError::DisallowedUrlComponent(
      "Percent-encoding (%) is not allowed in Paymos checkout or base URLs.",
    )
  }
  if url.contains("..") {
    raise CheckoutError::DisallowedUrlComponent(
      "Path traversal sequences (..) are not allowed in URLs.",
    )
  }
  if url.contains("?") {
    raise CheckoutError::DisallowedUrlComponent(
      "Query strings (?) are not allowed in Paymos checkout or base URLs.",
    )
  }
  if url.contains("#") {
    raise CheckoutError::DisallowedUrlComponent(
      "URL fragments (#) are not allowed in Paymos checkout or base URLs.",
    )
  }
  if contains_embedded_key_prefix(url) {
    raise CheckoutError::EmbeddedSecret
  }
}

///|
fn parse_authority_and_path(
  url : String,
) -> (String, String) raise CheckoutError {
  validate_strict_ascii_url_chars(url)
  guard url.strip_prefix("https://") is Some(rest_view) else {
    raise CheckoutError::InvalidScheme
  }
  let rest = rest_view.to_owned()
  let (authority, path) = match rest.find("/") {
    Some(idx) =>
      (
        rest.unsafe_substring(start=0, end=idx),
        rest.unsafe_substring(start=idx, end=rest.length()),
      )
    None => (rest, "")
  }
  if authority.length() == 0 {
    raise CheckoutError::MalformedHost("URL host must not be empty.")
  }
  if authority.contains("@") {
    raise CheckoutError::DisallowedAuthority(
      "Userinfo and embedded credentials (@) are not allowed in URLs.",
    )
  }
  if authority.contains(":") ||
    authority.contains("[") ||
    authority.contains("]") {
    raise CheckoutError::DisallowedAuthority(
      "Explicit ports (such as :443) and IPv6 literals are not allowed in URLs.",
    )
  }
  let host = ascii_to_lower(authority)
  if host.length() > 253 ||
    host.has_prefix(".") ||
    host.has_suffix(".") ||
    host.contains("..") {
    raise CheckoutError::MalformedHost(
      "Hostname must not start or end with a dot or contain empty labels.",
    )
  }
  let mut all_numeric = true
  for label_view in host.split(".") {
    let label = label_view.to_owned()
    if label.length() == 0 || label.length() > 63 {
      raise CheckoutError::MalformedHost("Malformed hostname label.")
    }
    let first = label[0].to_int()
    let last = label[label.length() - 1].to_int()
    if !is_ascii_alnum(first) || !is_ascii_alnum(last) {
      raise CheckoutError::MalformedHost(
        "Hostname labels must start and end with ASCII alphanumeric characters.",
      )
    }
    let mut label_digits = true
    for i = 0; i < label.length(); i = i + 1 {
      let c = label[i].to_int()
      if !is_ascii_alnum(c) && c != 0x2d {
        raise CheckoutError::MalformedHost(
          "Hostname contains disallowed characters.",
        )
      }
      if !is_ascii_digit(c) {
        label_digits = false
      }
    }
    if !label_digits {
      all_numeric = false
    }
  }
  if all_numeric {
    raise CheckoutError::MalformedHost("IP literal hostnames are not allowed.")
  }
  (host, path)
}

///|
/// Validates a Paymos invoice identifier (`4..=128` ASCII `[A-Za-z0-9_-]`, no `..`, no key prefixes).
pub fn validate_invoice_id(invoice_id : String) -> String raise CheckoutError {
  if invoice_id.length() < min_invoice_id_len ||
    invoice_id.length() > max_invoice_id_len {
    raise CheckoutError::InvalidInvoiceId(
      "invoice_id must be 4 to 128 ASCII characters.",
    )
  }
  if invoice_id.contains("..") {
    raise CheckoutError::InvalidInvoiceId("invoice_id must not contain '..'.")
  }
  for i = 0; i < invoice_id.length(); i = i + 1 {
    let c = invoice_id[i].to_int()
    if !is_ascii_alnum(c) && c != 0x5f && c != 0x2d {
      raise CheckoutError::InvalidInvoiceId(
        "invoice_id must contain only ASCII letters, digits, underscores, or hyphens.",
      )
    }
  }
  if contains_embedded_key_prefix(invoice_id) {
    raise CheckoutError::EmbeddedSecret
  }
  invoice_id
}

///|
/// Builds a canonical Hosted Checkout URL (`https://checkout.paymos.io/invoice/{invoice_id}`).
pub fn build_checkout_url(invoice_id : String) -> String raise CheckoutError {
  let valid = validate_invoice_id(invoice_id)
  "https://" + checkout_host + "/invoice/" + valid
}

///|
/// Builds a canonical short Hosted Checkout URL (`https://pay.paymos.io/i/{invoice_id}`).
pub fn build_short_checkout_url(
  invoice_id : String,
) -> String raise CheckoutError {
  let valid = validate_invoice_id(invoice_id)
  "https://" + short_checkout_host + "/i/" + valid
}

///|
/// Strictly validates a Paymos Hosted Checkout URL.
///
/// Accepts ONLY:
/// - `https://checkout.paymos.io/invoice/{id}`
/// - `https://pay.paymos.io/i/{id}`
pub fn validate_checkout_url(
  url : String,
) -> ValidatedCheckoutUrl raise CheckoutError {
  let (host, path) = parse_authority_and_path(url)
  let raw_id = if host == checkout_host {
    match path.strip_prefix("/invoice/") {
      Some(rest) => rest.to_owned()
      None =>
        raise CheckoutError::InvalidPath(
          "checkout.paymos.io URLs must match /invoice/{invoice_id}.",
        )
    }
  } else if host == short_checkout_host {
    match path.strip_prefix("/i/") {
      Some(rest) => rest.to_owned()
      None =>
        raise CheckoutError::InvalidPath(
          "pay.paymos.io URLs must match /i/{invoice_id}.",
        )
    }
  } else {
    raise CheckoutError::DisallowedHost(
      "Hosted Checkout host must be checkout.paymos.io or pay.paymos.io.",
    )
  }
  if raw_id.contains("/") {
    raise CheckoutError::InvalidPath(
      "Hosted Checkout URL must not contain extra path segments or trailing slashes.",
    )
  }
  let invoice_id = validate_invoice_id(raw_id)
  let normalized = "https://" + host + path
  { url: normalized, host, path, invoice_id, }
}

///|
/// Validates that a Paymos Merchant API base URL is strictly `https://api.paymos.io`.
///
/// Both Production and Sandbox share `https://api.paymos.io`.
pub fn validate_api_base_url(url : String) -> String raise CheckoutError {
  let (host, path) = parse_authority_and_path(url)
  if host != "api.paymos.io" {
    raise CheckoutError::DisallowedHost(
      "Paymos Merchant API host must be https://api.paymos.io (Production and Sandbox share this host).",
    )
  }
  if path != "" && path != "/" {
    raise CheckoutError::InvalidPath(
      "Paymos API base URL must not include a path suffix.",
    )
  }
  api_base_url
}
