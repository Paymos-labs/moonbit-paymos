///|
/// Canonical Paymos platform metadata, asset/network catalogs, ISO 4217 fiat
/// minor units, invoice lifecycle statuses, and webhook event types.

///|
/// Single shared Paymos Merchant API host for both Production and Sandbox.
///
/// Production vs. Sandbox is selected solely by the API key prefix
/// (`pk_live_*` / `rk_live_*` vs. `pk_test_*` / `rk_test_*`).
pub let api_base_url : String = "https://api.paymos.io"

///|
/// Paymos Merchant Dashboard host.
pub let dashboard_url : String = "https://app.paymos.io"

///|
/// Primary Hosted Checkout hostname (`https://checkout.paymos.io/invoice/{id}`).
pub let checkout_host : String = "checkout.paymos.io"

///|
/// Short Hosted Checkout hostname (`https://pay.paymos.io/i/{id}`).
pub let short_checkout_host : String = "pay.paymos.io"

///|
/// Canonical `Authorization` header scheme (`HMAC-SHA256 {api_key}:{base64_hmac_sha256}`).
pub let auth_scheme : String = "HMAC-SHA256"

///|
/// Canonical `Authorization` HTTP header name.
pub let authorization_header : String = "Authorization"

///|
/// Canonical request timestamp HTTP header name (`X-Request-Timestamp`).
pub let timestamp_header : String = "X-Request-Timestamp"

///|
/// Canonical webhook signature HTTP header name (`X-Webhook-Signature`).
pub let webhook_signature_header : String = "X-Webhook-Signature"

///|
/// Canonical RFC 9457 error type URI prefix.
pub let problem_type_base : String = "https://paymos.io/docs/errors/codes#"

///|
/// Canonical RFC 9457 `Content-Type` header value.
pub let problem_content_type : String = "application/problem+json; charset=utf-8"

///|
/// Default HTTP `User-Agent` header value for integrations using `paymos-dev/paymos`.
pub let user_agent : String = "paymos-moonbit/0.1.0"

///|
/// Standard Paymos incoming processing fee per settled incoming transfer.
pub let standard_processing_fee_percent : String = "1.0%"

///|
/// High-volume processing fee floor available on request.
pub let high_volume_processing_fee_floor : String = "0.3% on request"

///|
/// Canonical Paymos withdrawal commission disclosure.
pub let withdrawal_commission_note : String = "0% Paymos withdrawal commission (disclosed subsidised network fee only)"

///|
/// Canonical Paymos custody and ledger model description.
pub let custody_model : String = "Custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger)"

///|
/// Canonical Paymos self-serve onboarding description (present tense).
pub let onboarding_model : String = "Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up"

///|
/// Classification of a supported Paymos crypto asset.
#derive(Eq, Debug)
pub(all) enum AssetKind {
  /// USD-pegged stablecoin (2 invoice decimal places).
  Stablecoin
  /// Gold-backed asset (`XAUT`, 6 invoice decimal places).
  GoldBacked
}

///|
/// Metadata for a supported Paymos crypto asset.
#derive(Eq, Debug)
pub(all) struct CryptoAsset {
  code : String
  name : String
  kind : AssetKind
  invoice_decimals : Int32
}

///|
/// Returns the 4 supported stablecoins (2 invoice decimal places).
///
/// Gold-backed `XAUT` is returned separately by `gold_backed_assets()`.
pub fn stablecoins() -> Array[String] {
  ["USDT", "USDC", "USD1", "DAI"]
}

///|
/// Returns the 1 supported gold-backed asset (6 invoice decimal places).
pub fn gold_backed_assets() -> Array[String] {
  ["XAUT"]
}

///|
/// Returns all 5 supported Paymos crypto assets: 4 stablecoins (`USDT`, `USDC`,
/// `USD1`, `DAI`) and gold-backed `XAUT`.
pub fn crypto_assets() -> Array[CryptoAsset] {
  [
    {
      code: "USDT",
      name: "Tether USD",
      kind: AssetKind::Stablecoin,
      invoice_decimals: 2,
    },
    {
      code: "USDC",
      name: "USD Coin",
      kind: AssetKind::Stablecoin,
      invoice_decimals: 2,
    },
    {
      code: "USD1",
      name: "World Liberty Financial USD",
      kind: AssetKind::Stablecoin,
      invoice_decimals: 2,
    },
    {
      code: "DAI",
      name: "Dai",
      kind: AssetKind::Stablecoin,
      invoice_decimals: 2,
    },
    {
      code: "XAUT",
      name: "Tether Gold",
      kind: AssetKind::GoldBacked,
      invoice_decimals: 6,
    },
  ]
}

///|
/// Blockchain address family for a supported Paymos network.
#derive(Eq, Debug)
pub(all) enum AddressGroup {
  Tron
  Evm
  Ton
  Solana
  Near
  Sui
}

///|
/// Metadata for a supported Paymos mainnet network.
#derive(Eq, Debug)
pub(all) struct NetworkInfo {
  code : String
  name : String
  supports_deposit : Bool
  supports_payment_channel : Bool
  supports_withdrawal : Bool
  address_group : AddressGroup
}

///|
/// Returns all 13 mainnet networks supported for invoice deposits.
pub fn deposit_networks() -> Array[String] {
  [
    "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE", "TON",
    "AVAX", "SOL", "NEAR", "SUI", "PLASMA",
  ]
}

///|
/// Returns all 11 mainnet networks supported for Payment Channels (`NEAR` and `SUI` are deposit-only).
pub fn payment_channel_networks() -> Array[String] {
  [
    "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE", "TON",
    "AVAX", "SOL", "PLASMA",
  ]
}

///|
/// Returns all 11 mainnet networks supported for withdrawals (`NEAR` and `SUI` are deposit-only).
pub fn withdrawal_networks() -> Array[String] {
  [
    "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE", "TON",
    "AVAX", "SOL", "PLASMA",
  ]
}

///|
/// Returns the 2 deposit-only networks (`NEAR` and `SUI`).
pub fn deposit_only_networks() -> Array[String] {
  ["NEAR", "SUI"]
}

///|
/// Returns full metadata for all 13 Paymos mainnet networks.
pub fn networks() -> Array[NetworkInfo] {
  [
    {
      code: "TRC20",
      name: "Tron",
      supports_deposit: true,
      supports_payment_channel: true,
      supports_withdrawal: true,
      address_group: AddressGroup::Tron,
    },
    {
      code: "ERC20",
      name: "Ethereum",
      supports_deposit: true,
      supports_payment_channel: true,
      supports_withdrawal: true,
      address_group: AddressGroup::Evm,
    },
    {
      code: "BEP20",
      name: "BNB Smart Chain",
      supports_deposit: true,
      supports_payment_channel: true,
      supports_withdrawal: true,
      address_group: AddressGroup::Evm,
    },
    {
      code: "POLYGON",
      name: "Polygon",
      supports_deposit: true,
      supports_payment_channel: true,
      supports_withdrawal: true,
      address_group: AddressGroup::Evm,
    },
    {
      code: "ARBITRUM",
      name: "Arbitrum",
      supports_deposit: true,
      supports_payment_channel: true,
      supports_withdrawal: true,
      address_group: AddressGroup::Evm,
    },
    {
      code: "OPTIMISM",
      name: "Optimism",
      supports_deposit: true,
      supports_payment_channel: true,
      supports_withdrawal: true,
      address_group: AddressGroup::Evm,
    },
    {
      code: "BASE",
      name: "Base",
      supports_deposit: true,
      supports_payment_channel: true,
      supports_withdrawal: true,
      address_group: AddressGroup::Evm,
    },
    {
      code: "TON",
      name: "TON",
      supports_deposit: true,
      supports_payment_channel: true,
      supports_withdrawal: true,
      address_group: AddressGroup::Ton,
    },
    {
      code: "AVAX",
      name: "Avalanche",
      supports_deposit: true,
      supports_payment_channel: true,
      supports_withdrawal: true,
      address_group: AddressGroup::Evm,
    },
    {
      code: "SOL",
      name: "Solana",
      supports_deposit: true,
      supports_payment_channel: true,
      supports_withdrawal: true,
      address_group: AddressGroup::Solana,
    },
    {
      code: "NEAR",
      name: "NEAR",
      supports_deposit: true,
      supports_payment_channel: false,
      supports_withdrawal: false,
      address_group: AddressGroup::Near,
    },
    {
      code: "SUI",
      name: "Sui",
      supports_deposit: true,
      supports_payment_channel: false,
      supports_withdrawal: false,
      address_group: AddressGroup::Sui,
    },
    {
      code: "PLASMA",
      name: "Plasma",
      supports_deposit: true,
      supports_payment_channel: true,
      supports_withdrawal: true,
      address_group: AddressGroup::Evm,
    },
  ]
}

///|
/// Supported ISO 4217 fiat currency metadata for Paymos invoice pricing.
#derive(Eq, Debug)
pub(all) struct FiatCurrency {
  code : String
  minor_units : Int32
}

///|
/// Returns all 45 ISO 4217 fiat currencies supported for Paymos invoice pricing:
/// - `0` decimals (4): `JPY`, `KRW`, `VND`, `CLP`
/// - `3` decimals (2): `BHD`, `KWD`
/// - `2` decimals (39): remaining supported fiat currencies
pub fn fiat_currencies() -> Array[FiatCurrency] {
  [
    { code: "USD", minor_units: 2, },
    { code: "EUR", minor_units: 2, },
    { code: "GBP", minor_units: 2, },
    { code: "CHF", minor_units: 2, },
    { code: "CAD", minor_units: 2, },
    { code: "AUD", minor_units: 2, },
    { code: "NZD", minor_units: 2, },
    { code: "JPY", minor_units: 0, },
    { code: "PLN", minor_units: 2, },
    { code: "CZK", minor_units: 2, },
    { code: "DKK", minor_units: 2, },
    { code: "SEK", minor_units: 2, },
    { code: "NOK", minor_units: 2, },
    { code: "HUF", minor_units: 2, },
    { code: "RUB", minor_units: 2, },
    { code: "UAH", minor_units: 2, },
    { code: "GEL", minor_units: 2, },
    { code: "CNY", minor_units: 2, },
    { code: "HKD", minor_units: 2, },
    { code: "KRW", minor_units: 0, },
    { code: "INR", minor_units: 2, },
    { code: "IDR", minor_units: 2, },
    { code: "MYR", minor_units: 2, },
    { code: "PHP", minor_units: 2, },
    { code: "THB", minor_units: 2, },
    { code: "VND", minor_units: 0, },
    { code: "PKR", minor_units: 2, },
    { code: "SGD", minor_units: 2, },
    { code: "BRL", minor_units: 2, },
    { code: "MXN", minor_units: 2, },
    { code: "ARS", minor_units: 2, },
    { code: "CLP", minor_units: 0, },
    { code: "TRY", minor_units: 2, },
    { code: "AED", minor_units: 2, },
    { code: "ILS", minor_units: 2, },
    { code: "NGN", minor_units: 2, },
    { code: "ZAR", minor_units: 2, },
    { code: "BDT", minor_units: 2, },
    { code: "BHD", minor_units: 3, },
    { code: "BMD", minor_units: 2, },
    { code: "KWD", minor_units: 3, },
    { code: "LKR", minor_units: 2, },
    { code: "MMK", minor_units: 2, },
    { code: "SAR", minor_units: 2, },
    { code: "TWD", minor_units: 2, },
  ]
}

///|
/// All 9 canonical Paymos invoice lifecycle statuses.
#derive(Eq, Debug)
pub(all) enum InvoiceStatus {
  AwaitingClient
  AwaitingPayment
  Confirming
  UnderpaidWaiting
  Paid
  PaidOver
  Underpaid
  Expired
  Cancelled
}

///|
/// Returns all 9 canonical invoice statuses in lifecycle order.
pub fn InvoiceStatus::all() -> Array[InvoiceStatus] {
  [
    InvoiceStatus::AwaitingClient,
    InvoiceStatus::AwaitingPayment,
    InvoiceStatus::Confirming,
    InvoiceStatus::UnderpaidWaiting,
    InvoiceStatus::Paid,
    InvoiceStatus::PaidOver,
    InvoiceStatus::Underpaid,
    InvoiceStatus::Expired,
    InvoiceStatus::Cancelled,
  ]
}

///|
/// Returns the exact wire string representation of an `InvoiceStatus`.
pub fn InvoiceStatus::to_wire(self : InvoiceStatus) -> String {
  match self {
    InvoiceStatus::AwaitingClient => "awaiting_client"
    InvoiceStatus::AwaitingPayment => "awaiting_payment"
    InvoiceStatus::Confirming => "confirming"
    InvoiceStatus::UnderpaidWaiting => "underpaid_waiting"
    InvoiceStatus::Paid => "paid"
    InvoiceStatus::PaidOver => "paid_over"
    InvoiceStatus::Underpaid => "underpaid"
    InvoiceStatus::Expired => "expired"
    InvoiceStatus::Cancelled => "cancelled"
  }
}

///|
/// Parses an exact wire string into a canonical `InvoiceStatus`.
pub fn InvoiceStatus::from_wire(value : String) -> InvoiceStatus? {
  match value {
    "awaiting_client" => Some(InvoiceStatus::AwaitingClient)
    "awaiting_payment" => Some(InvoiceStatus::AwaitingPayment)
    "confirming" => Some(InvoiceStatus::Confirming)
    "underpaid_waiting" => Some(InvoiceStatus::UnderpaidWaiting)
    "paid" => Some(InvoiceStatus::Paid)
    "paid_over" => Some(InvoiceStatus::PaidOver)
    "underpaid" => Some(InvoiceStatus::Underpaid)
    "expired" => Some(InvoiceStatus::Expired)
    "cancelled" => Some(InvoiceStatus::Cancelled)
    _ => None
  }
}

///|
/// Returns `true` if this invoice status is terminal (`paid`, `paid_over`,
/// `underpaid`, `expired`, or `cancelled`).
pub fn InvoiceStatus::is_final(self : InvoiceStatus) -> Bool {
  match self {
    InvoiceStatus::Paid
    | InvoiceStatus::PaidOver
    | InvoiceStatus::Underpaid
    | InvoiceStatus::Expired
    | InvoiceStatus::Cancelled => true
    _ => false
  }
}

///|
/// All 18 canonical Paymos webhook event types (9 invoice + 6 withdrawal + 3 payment channel).
#derive(Eq, Debug)
pub(all) enum WebhookEventType {
  InvoiceAwaitingPayment
  InvoiceConfirming
  InvoiceUnderpaidWaiting
  InvoicePaid
  InvoicePaidOver
  InvoiceUnderpaid
  InvoiceExpired
  InvoiceCancelled
  InvoicePaidLate
  WithdrawalCreated
  WithdrawalProcessing
  WithdrawalCompleted
  WithdrawalFailed
  WithdrawalCancelled
  WithdrawalCompletionRewound
  PaymentChannelDepositConfirming
  PaymentChannelDepositReorged
  PaymentChannelDepositConfirmed
}

///|
/// Returns all 18 canonical Paymos webhook event types.
pub fn WebhookEventType::all() -> Array[WebhookEventType] {
  [
    WebhookEventType::InvoiceAwaitingPayment,
    WebhookEventType::InvoiceConfirming,
    WebhookEventType::InvoiceUnderpaidWaiting,
    WebhookEventType::InvoicePaid,
    WebhookEventType::InvoicePaidOver,
    WebhookEventType::InvoiceUnderpaid,
    WebhookEventType::InvoiceExpired,
    WebhookEventType::InvoiceCancelled,
    WebhookEventType::InvoicePaidLate,
    WebhookEventType::WithdrawalCreated,
    WebhookEventType::WithdrawalProcessing,
    WebhookEventType::WithdrawalCompleted,
    WebhookEventType::WithdrawalFailed,
    WebhookEventType::WithdrawalCancelled,
    WebhookEventType::WithdrawalCompletionRewound,
    WebhookEventType::PaymentChannelDepositConfirming,
    WebhookEventType::PaymentChannelDepositReorged,
    WebhookEventType::PaymentChannelDepositConfirmed,
  ]
}

///|
/// Returns the exact dot-separated wire string for a `WebhookEventType`.
pub fn WebhookEventType::to_wire(self : WebhookEventType) -> String {
  match self {
    WebhookEventType::InvoiceAwaitingPayment => "invoice.awaiting_payment"
    WebhookEventType::InvoiceConfirming => "invoice.confirming"
    WebhookEventType::InvoiceUnderpaidWaiting => "invoice.underpaid_waiting"
    WebhookEventType::InvoicePaid => "invoice.paid"
    WebhookEventType::InvoicePaidOver => "invoice.paid_over"
    WebhookEventType::InvoiceUnderpaid => "invoice.underpaid"
    WebhookEventType::InvoiceExpired => "invoice.expired"
    WebhookEventType::InvoiceCancelled => "invoice.cancelled"
    WebhookEventType::InvoicePaidLate => "invoice.paid_late"
    WebhookEventType::WithdrawalCreated => "withdrawal.created"
    WebhookEventType::WithdrawalProcessing => "withdrawal.processing"
    WebhookEventType::WithdrawalCompleted => "withdrawal.completed"
    WebhookEventType::WithdrawalFailed => "withdrawal.failed"
    WebhookEventType::WithdrawalCancelled => "withdrawal.cancelled"
    WebhookEventType::WithdrawalCompletionRewound =>
      "withdrawal.completion_rewound"
    WebhookEventType::PaymentChannelDepositConfirming =>
      "payment_channel.deposit.confirming"
    WebhookEventType::PaymentChannelDepositReorged =>
      "payment_channel.deposit.reorged"
    WebhookEventType::PaymentChannelDepositConfirmed =>
      "payment_channel.deposit.confirmed"
  }
}

///|
/// Parses an exact wire string into a canonical `WebhookEventType`.
pub fn WebhookEventType::from_wire(value : String) -> WebhookEventType? {
  match value {
    "invoice.awaiting_payment" => Some(WebhookEventType::InvoiceAwaitingPayment)
    "invoice.confirming" => Some(WebhookEventType::InvoiceConfirming)
    "invoice.underpaid_waiting" =>
      Some(WebhookEventType::InvoiceUnderpaidWaiting)
    "invoice.paid" => Some(WebhookEventType::InvoicePaid)
    "invoice.paid_over" => Some(WebhookEventType::InvoicePaidOver)
    "invoice.underpaid" => Some(WebhookEventType::InvoiceUnderpaid)
    "invoice.expired" => Some(WebhookEventType::InvoiceExpired)
    "invoice.cancelled" => Some(WebhookEventType::InvoiceCancelled)
    "invoice.paid_late" => Some(WebhookEventType::InvoicePaidLate)
    "withdrawal.created" => Some(WebhookEventType::WithdrawalCreated)
    "withdrawal.processing" => Some(WebhookEventType::WithdrawalProcessing)
    "withdrawal.completed" => Some(WebhookEventType::WithdrawalCompleted)
    "withdrawal.failed" => Some(WebhookEventType::WithdrawalFailed)
    "withdrawal.cancelled" => Some(WebhookEventType::WithdrawalCancelled)
    "withdrawal.completion_rewound" =>
      Some(WebhookEventType::WithdrawalCompletionRewound)
    "payment_channel.deposit.confirming" =>
      Some(WebhookEventType::PaymentChannelDepositConfirming)
    "payment_channel.deposit.reorged" =>
      Some(WebhookEventType::PaymentChannelDepositReorged)
    "payment_channel.deposit.confirmed" =>
      Some(WebhookEventType::PaymentChannelDepositConfirmed)
    _ => None
  }
}

///|
/// Returns `true` if `code` is one of the 4 supported stablecoins (`USDT`, `USDC`, `USD1`, `DAI`).
///
/// Gold-backed `XAUT` returns `false`.
pub fn is_stablecoin(code : String) -> Bool {
  match code {
    "USDT" | "USDC" | "USD1" | "DAI" => true
    _ => false
  }
}

///|
/// Returns `true` if `code` is a supported gold-backed asset (`XAUT`).
pub fn is_gold_backed_asset(code : String) -> Bool {
  code == "XAUT"
}

///|
/// Looks up canonical metadata for a supported Paymos crypto asset.
pub fn crypto_asset(code : String) -> CryptoAsset? {
  for asset in crypto_assets() {
    if asset.code == code {
      return Some(asset)
    }
  }
  None
}

///|
/// Returns `true` if `code` is any of the 5 supported Paymos crypto assets.
pub fn is_crypto_asset(code : String) -> Bool {
  crypto_asset(code) is Some(_)
}

///|
/// Returns the canonical invoice decimal places for a supported crypto asset
/// (`2` for stablecoins, `6` for gold-backed `XAUT`).
pub fn asset_decimals(code : String) -> Int32? {
  match crypto_asset(code) {
    Some(a) => Some(a.invoice_decimals)
    None => None
  }
}

///|
/// Looks up canonical metadata for a supported Paymos mainnet network.
pub fn network_info(code : String) -> NetworkInfo? {
  for net in networks() {
    if net.code == code {
      return Some(net)
    }
  }
  None
}

///|
/// Returns `true` if `code` is one of the 13 supported mainnet deposit networks.
pub fn is_deposit_network(code : String) -> Bool {
  network_info(code) is Some(_)
}

///|
/// Returns `true` if `code` is one of the 11 Payment Channel networks (`NEAR` and `SUI` excluded).
pub fn is_payment_channel_network(code : String) -> Bool {
  match network_info(code) {
    Some(n) => n.supports_payment_channel
    None => false
  }
}

///|
/// Returns `true` if `code` is one of the 11 withdrawal networks (`NEAR` and `SUI` excluded).
pub fn is_withdrawal_network(code : String) -> Bool {
  match network_info(code) {
    Some(n) => n.supports_withdrawal
    None => false
  }
}

///|
/// Returns `true` if `code` is a deposit-only network (`NEAR` or `SUI`).
pub fn is_deposit_only_network(code : String) -> Bool {
  code == "NEAR" || code == "SUI"
}

///|
/// Returns the canonical ISO 4217 minor units (`0`, `2`, or `3`) for a supported fiat currency.
pub fn fiat_minor_units(code : String) -> Int32? {
  for f in fiat_currencies() {
    if f.code == code {
      return Some(f.minor_units)
    }
  }
  None
}

///|
/// Returns `true` if `code` is one of the 45 supported ISO 4217 fiat currencies.
pub fn is_fiat_currency(code : String) -> Bool {
  fiat_minor_units(code) is Some(_)
}

///|
/// Returns `true` if `code` is a valid Paymos invoice pricing currency (crypto or fiat).
pub fn is_supported_invoice_currency(code : String) -> Bool {
  is_crypto_asset(code) || is_fiat_currency(code)
}

///|
/// Maps an HTTP status code to its canonical Paymos SDK error category.
pub fn error_category_for_status(status : Int32) -> String {
  match status {
    400 => "validation"
    401 => "authentication"
    403 => "permission"
    404 => "not_found"
    409 => "conflict"
    410 => "gone"
    429 => "rate_limit"
    500 => "server"
    503 => "unavailable"
    s =>
      if s >= 501 && s <= 599 {
        "server"
      } else if s >= 400 && s <= 499 {
        "client"
      } else {
        "unknown"
      }
  }
}
