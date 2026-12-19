///|
/// Validated canonical JSON request payload builders for Paymos Merchant API v1:
/// - `CreateInvoiceRequest` (`POST /v1/invoices`)
/// - `CancelInvoiceRequest` (`POST /v1/invoices/{id}/cancel`, `reason` 1..500 chars)
/// - `CreatePaymentChannelRequest` (`POST /v1/payment-channels`, ONLY `project_id` & `external_id`)
/// - `CreateRefundRequest` (`POST /v1/refunds`, server-calculated `full` | `overpayment`)

///|
/// Errors returned when validating or serializing a Paymos Merchant API request payload.
#derive(Eq, Debug)
pub(all) suberror PayloadError {
  InvalidField(field~ : String, message~ : String)
}

///|
/// One product line item in `CreateInvoiceRequest`.
#derive(Eq, Debug)
pub(all) struct InvoiceProductItem {
  title : String
  description : String?
  quantity : Int32
  unit_amount : String
}

///|
/// Controls how the optional `products` field is encoded on `CreateInvoiceRequest`.
#derive(Eq, Debug)
pub(all) enum ProductsOption {
  /// Omit `products` from the JSON payload (legacy invoice without line items).
  Omit
  /// Emit `"products":null` explicitly.
  Null
  /// Emit a validated array of 1..=50 product items.
  Items(Array[InvoiceProductItem])
}

///|
/// Validated payload builder for `POST /v1/invoices`.
#derive(Eq, Debug)
pub(all) struct CreateInvoiceRequest {
  project_id : String
  amount : String
  currency : String
  external_order_id : String
  network : String?
  customer_fee_percent : Int32?
  client_id : String?
  products : ProductsOption
}

///|
/// Validated payload builder for `POST /v1/invoices/{id}/cancel`.
///
/// `reason` must contain 1..=500 Unicode scalar characters and must not be blank.
#derive(Eq, Debug)
pub(all) struct CancelInvoiceRequest {
  reason : String
}

///|
/// Validated payload builder for `POST /v1/payment-channels`.
///
/// Per the Paymos wire contract, `POST /v1/payment-channels` accepts ONLY
/// `project_id` and `external_id`.
#derive(Eq, Debug)
pub(all) struct CreatePaymentChannelRequest {
  project_id : String
  external_id : String
}

///|
/// Canonical server-calculated refund mode for `POST /v1/refunds`.
#derive(Eq, Debug)
pub(all) enum RefundMode {
  Full
  Overpayment
}

///|
/// Returns the exact wire string for a `RefundMode`.
pub fn RefundMode::to_wire(self : RefundMode) -> String {
  match self {
    RefundMode::Full => "full"
    RefundMode::Overpayment => "overpayment"
  }
}

///|
/// Validated payload builder for `POST /v1/refunds` (server-calculated refund).
#derive(Eq, Debug)
pub(all) struct CreateRefundRequest {
  invoice_id : String
  mode : RefundMode
  external_order_id : String
}

///|
fn is_non_negative_decimal_string(val : String) -> Bool {
  let len = val.length()
  if len == 0 || len > 40 {
    return false
  }
  match val.split_once(".") {
    Some((int_v, frac_v)) => {
      let int_part = int_v.to_owned()
      let frac_part = frac_v.to_owned()
      if int_part.length() == 0 ||
        frac_part.length() < 1 ||
        frac_part.length() > 18 ||
        frac_part.contains(".") {
        return false
      }
      if int_part.length() > 20 ||
        (int_part.length() > 1 && int_part[0].to_int() == 0x30) {
        return false
      }
      for i = 0; i < int_part.length(); i = i + 1 {
        if !is_ascii_digit(int_part[i].to_int()) {
          return false
        }
      }
      for i = 0; i < frac_part.length(); i = i + 1 {
        if !is_ascii_digit(frac_part[i].to_int()) {
          return false
        }
      }
      true
    }
    None => {
      if len > 20 || (len > 1 && val[0].to_int() == 0x30) {
        return false
      }
      for i = 0; i < len; i = i + 1 {
        if !is_ascii_digit(val[i].to_int()) {
          return false
        }
      }
      true
    }
  }
}

///|
fn is_positive_decimal_string(val : String) -> Bool {
  if !is_non_negative_decimal_string(val) {
    return false
  }
  for i = 0; i < val.length(); i = i + 1 {
    let c = val[i].to_int()
    if c >= 0x31 && c <= 0x39 {
      return true
    }
  }
  false
}

///|
fn fractional_digit_count(val : String) -> Int32 {
  match val.split_once(".") {
    Some((_, frac)) => frac.length()
    None => 0
  }
}

///|
fn validate_non_blank_text(
  val : String,
  field : String,
  max_chars : Int32,
) -> String raise PayloadError {
  if has_unpaired_surrogate(val) {
    raise PayloadError::InvalidField(
      field~,
      message=field + " must not contain unpaired UTF-16 surrogates.",
    )
  }
  if has_control_chars(val) {
    raise PayloadError::InvalidField(
      field~,
      message=field + " must not contain control characters.",
    )
  }
  let trimmed = val.trim().to_owned()
  if trimmed.length() == 0 {
    raise PayloadError::InvalidField(field~, message=field + " is required.")
  }
  if trimmed.char_length() > max_chars {
    raise PayloadError::InvalidField(
      field~,
      message=field + " exceeds maximum character length.",
    )
  }
  trimmed
}

///|
fn validate_project_id(val : String) -> String raise PayloadError {
  let trimmed = validate_non_blank_text(val, "project_id", 128)
  if contains_embedded_key_prefix(trimmed) {
    raise PayloadError::InvalidField(
      field="project_id",
      message="project_id must not contain Paymos credential prefixes.",
    )
  }
  guard trimmed.strip_prefix("prj_") is Some(suffix_view) else {
    raise PayloadError::InvalidField(
      field="project_id",
      message="project_id must start with 'prj_' followed by ASCII letters, digits, underscores, or hyphens.",
    )
  }
  let suffix = suffix_view.to_owned()
  if suffix.length() == 0 {
    raise PayloadError::InvalidField(
      field="project_id",
      message="project_id must have a non-empty suffix after 'prj_'.",
    )
  }
  for i = 0; i < suffix.length(); i = i + 1 {
    let c = suffix[i].to_int()
    if !is_ascii_alnum(c) && c != 0x5f && c != 0x2d {
      raise PayloadError::InvalidField(
        field="project_id",
        message="project_id must contain only ASCII letters, digits, underscores, or hyphens after 'prj_'.",
      )
    }
  }
  trimmed
}

///|
fn validate_external_id(
  val : String,
  field : String,
) -> String raise PayloadError {
  let trimmed = validate_non_blank_text(val, field, 128)
  if contains_embedded_key_prefix(trimmed) {
    raise PayloadError::InvalidField(
      field~,
      message=field + " must not contain Paymos credential prefixes.",
    )
  }
  trimmed
}

///|
fn encode_json_string(s : String) -> String {
  Json::string(s).stringify()
}

///|
/// Creates a `CreateInvoiceRequest` with optional fields defaulting to unset.
pub fn CreateInvoiceRequest::new(
  project_id : String,
  amount : String,
  currency : String,
  external_order_id : String,
  network~ : String? = None,
  customer_fee_percent~ : Int32? = None,
  client_id~ : String? = None,
  products~ : ProductsOption = ProductsOption::Omit,
) -> CreateInvoiceRequest {
  {
    project_id,
    amount,
    currency,
    external_order_id,
    network,
    customer_fee_percent,
    client_id,
    products,
  }
}

///|
/// Validates `CreateInvoiceRequest` against Paymos canonical asset, fiat minor-unit,
/// deposit-network, fee-percent, and product-line rules, and serializes deterministic JSON.
pub fn CreateInvoiceRequest::to_json_string(
  self : CreateInvoiceRequest,
) -> String raise PayloadError {
  let project_id = validate_project_id(self.project_id)
  if !is_positive_decimal_string(self.amount) {
    raise PayloadError::InvalidField(
      field="amount",
      message="amount must be a positive canonical decimal string.",
    )
  }
  let raw_currency = validate_non_blank_text(self.currency, "currency", 16)
  let currency = ascii_to_upper(raw_currency)
  if !is_supported_invoice_currency(currency) {
    raise PayloadError::InvalidField(
      field="currency",
      message="currency must be one of Paymos's 5 crypto assets or 45 supported ISO 4217 fiat currencies.",
    )
  }
  let frac_digits = fractional_digit_count(self.amount)
  match fiat_minor_units(currency) {
    Some(minor_units) =>
      if frac_digits > minor_units {
        raise PayloadError::InvalidField(
          field="amount",
          message="amount exceeds ISO 4217 minor-unit decimal places for " +
            currency +
            ".",
        )
      }
    None =>
      match asset_decimals(currency) {
        Some(asset_dp) =>
          if frac_digits > asset_dp {
            raise PayloadError::InvalidField(
              field="amount",
              message="amount exceeds canonical invoice decimal places for " +
                currency +
                ".",
            )
          }
        None => ()
      }
  }
  let external_order_id = validate_external_id(
    self.external_order_id,
    "external_order_id",
  )
  let clean_network : String? = match self.network {
    Some(net_raw) => {
      let net = validate_non_blank_text(net_raw, "network", 32)
      if is_fiat_currency(currency) {
        raise PayloadError::InvalidField(
          field="network",
          message="network cannot be specified when currency is a fiat currency.",
        )
      }
      if !is_deposit_network(net) {
        raise PayloadError::InvalidField(
          field="network",
          message="network must be one of the 13 supported Paymos deposit networks.",
        )
      }
      Some(net)
    }
    None => None
  }
  match self.customer_fee_percent {
    Some(cfp) if cfp < 0 || cfp > 100 =>
      raise PayloadError::InvalidField(
        field="customer_fee_percent",
        message="customer_fee_percent must be an integer between 0 and 100.",
      )
    _ => ()
  }
  let clean_client_id : String? = match self.client_id {
    Some(cid) => {
      let clean = validate_non_blank_text(cid, "client_id", 200)
      if contains_embedded_key_prefix(clean) {
        raise PayloadError::InvalidField(
          field="client_id",
          message="client_id must not contain Paymos credential prefixes.",
        )
      }
      Some(clean)
    }
    None => None
  }

  let sb = StringBuilder::StringBuilder()
  sb.write_string("{\"project_id\":")
  sb.write_string(encode_json_string(project_id))
  sb.write_string(",\"amount\":")
  sb.write_string(encode_json_string(self.amount))
  sb.write_string(",\"currency\":")
  sb.write_string(encode_json_string(currency))
  sb.write_string(",\"external_order_id\":")
  sb.write_string(encode_json_string(external_order_id))

  match clean_network {
    Some(net) => {
      sb.write_string(",\"network\":")
      sb.write_string(encode_json_string(net))
    }
    None => ()
  }
  match self.customer_fee_percent {
    Some(cfp) => {
      sb.write_string(",\"customer_fee_percent\":")
      sb.write_string(cfp.to_string())
    }
    None => ()
  }
  match clean_client_id {
    Some(cid) => {
      sb.write_string(",\"client_id\":")
      sb.write_string(encode_json_string(cid))
    }
    None => ()
  }
  match self.products {
    ProductsOption::Omit => ()
    ProductsOption::Null => sb.write_string(",\"products\":null")
    ProductsOption::Items(items) => {
      if items.length() < 1 || items.length() > 50 {
        raise PayloadError::InvalidField(
          field="products",
          message="products must contain between 1 and 50 items.",
        )
      }
      sb.write_string(",\"products\":[")
      for i = 0; i < items.length(); i = i + 1 {
        let item = items[i]
        let title = validate_non_blank_text(item.title, "products.title", 200)
        if item.quantity < 1 {
          raise PayloadError::InvalidField(
            field="products.quantity",
            message="Product quantity must be an integer >= 1.",
          )
        }
        if !is_non_negative_decimal_string(item.unit_amount) {
          raise PayloadError::InvalidField(
            field="products.unit_amount",
            message="Product unit_amount must be a canonical non-negative decimal string.",
          )
        }
        if i > 0 {
          sb.write_char(',')
        }
        sb.write_string("{\"title\":")
        sb.write_string(encode_json_string(title))
        match item.description {
          Some(desc) => {
            if has_unpaired_surrogate(desc) || has_control_chars(desc) {
              raise PayloadError::InvalidField(
                field="products.description",
                message="Product description must not contain control characters or unpaired surrogates.",
              )
            }
            let trimmed_desc = desc.trim().to_owned()
            if trimmed_desc.length() > 0 {
              if trimmed_desc.char_length() > 2000 {
                raise PayloadError::InvalidField(
                  field="products.description",
                  message="Product description exceeds maximum length of 2000 characters.",
                )
              }
              sb.write_string(",\"description\":")
              sb.write_string(encode_json_string(trimmed_desc))
            }
          }
          None => ()
        }
        sb.write_string(",\"quantity\":")
        sb.write_string(item.quantity.to_string())
        sb.write_string(",\"unit_amount\":")
        sb.write_string(encode_json_string(item.unit_amount))
        sb.write_char('}')
      }
      sb.write_char(']')
    }
  }
  sb.write_char('}')
  sb.to_string()
}

///|
/// Validates and constructs a `CancelInvoiceRequest` (`reason` 1..=500 Unicode chars, non-blank).
pub fn CancelInvoiceRequest::new(
  reason : String,
) -> CancelInvoiceRequest raise PayloadError {
  if has_unpaired_surrogate(reason) {
    raise PayloadError::InvalidField(
      field="reason",
      message="Cancellation reason must not contain unpaired UTF-16 surrogates.",
    )
  }
  if has_control_chars(reason) {
    raise PayloadError::InvalidField(
      field="reason",
      message="Cancellation reason must not contain control characters.",
    )
  }
  let char_count = reason.char_length()
  if reason.trim().length() == 0 || char_count < 1 || char_count > 500 {
    raise PayloadError::InvalidField(
      field="reason",
      message="Cancellation reason must contain 1 to 500 non-whitespace Unicode characters.",
    )
  }
  { reason, }
}

///|
/// Serializes `CancelInvoiceRequest` to canonical JSON (`{"reason":...}`).
pub fn CancelInvoiceRequest::to_json_string(
  self : CancelInvoiceRequest,
) -> String raise PayloadError {
  let valid = CancelInvoiceRequest::new(self.reason)
  "{\"reason\":" + encode_json_string(valid.reason) + "}"
}

///|
/// Validates and constructs a `CreatePaymentChannelRequest` containing ONLY
/// `project_id` and `external_id`.
pub fn CreatePaymentChannelRequest::new(
  project_id : String,
  external_id : String,
) -> CreatePaymentChannelRequest raise PayloadError {
  let clean_project_id = validate_project_id(project_id)
  let clean_external_id = validate_external_id(external_id, "external_id")
  { project_id: clean_project_id, external_id: clean_external_id, }
}

///|
/// Serializes `CreatePaymentChannelRequest` to canonical JSON with ONLY
/// `project_id` and `external_id`.
pub fn CreatePaymentChannelRequest::to_json_string(
  self : CreatePaymentChannelRequest,
) -> String raise PayloadError {
  let valid = CreatePaymentChannelRequest::new(
    self.project_id,
    self.external_id,
  )
  "{\"project_id\":" +
  encode_json_string(valid.project_id) +
  ",\"external_id\":" +
  encode_json_string(valid.external_id) +
  "}"
}

///|
/// Validates and constructs a server-calculated `CreateRefundRequest` (`POST /v1/refunds`).
pub fn CreateRefundRequest::new(
  invoice_id : String,
  mode : RefundMode,
  external_order_id : String,
) -> CreateRefundRequest raise PayloadError {
  let raw_inv = validate_non_blank_text(invoice_id, "invoice_id", 128)
  let clean_inv = validate_invoice_id(raw_inv) catch {
    _ =>
      raise PayloadError::InvalidField(
        field="invoice_id",
        message="invoice_id must be a valid Paymos invoice identifier (inv_*).",
      )
  }
  if !clean_inv.has_prefix("inv_") || clean_inv.length() <= 4 {
    raise PayloadError::InvalidField(
      field="invoice_id",
      message="invoice_id must start with 'inv_' followed by a non-empty identifier.",
    )
  }
  let clean_order = validate_external_id(external_order_id, "external_order_id")
  { invoice_id: clean_inv, mode, external_order_id: clean_order, }
}

///|
/// Serializes `CreateRefundRequest` to canonical JSON (`invoice_id`, `mode`, `external_order_id`).
pub fn CreateRefundRequest::to_json_string(
  self : CreateRefundRequest,
) -> String raise PayloadError {
  let valid = CreateRefundRequest::new(
    self.invoice_id,
    self.mode,
    self.external_order_id,
  )
  "{\"invoice_id\":" +
  encode_json_string(valid.invoice_id) +
  ",\"mode\":" +
  encode_json_string(valid.mode.to_wire()) +
  ",\"external_order_id\":" +
  encode_json_string(valid.external_order_id) +
  "}"
}
