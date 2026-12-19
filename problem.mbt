///|
/// Strict RFC 9457 `ProblemDetails` model, canonical response headers, and
/// fail-closed linear-time (`O(N)`) secret redactor.
///
/// Redaction ALWAYS runs on the full input string BEFORE any truncation, handles
/// raw and multi-pass `%XX`, `\xXX`, `\uXXXX` (including surrogate pairs and lone
/// surrogates), `\u{...}`, `\UXXXXXXXX`, single-character escapes (`\b`, `\f`, `\v`,
/// `\0`, `\n`, `\r`, `\t`, `\/`, `\"`, `\\`), Pass-0 prefix blinding (`%0A`, `%09`,
/// `%C2%A0`, `%E2%80%8B`, `\u0130`, `\u212a`, raw non-ASCII), `HMAC-SHA256` /
/// `Bearer` / `Basic` credentials (preserving `Basic realm=...`), and `t=` / `v1=`
/// webhook signatures in any order without ever splitting `[REDACTED]` or UTF-8 /
/// UTF-16 sequences.

///|
/// Replacement sentinel emitted for redacted secrets.
pub let redacted : String = "[REDACTED]"

///|
/// Default maximum diagnostic length in UTF-8 bytes for `redact_and_truncate`.
pub let default_max_diagnostic_length : Int32 = 512

///|
/// Maximum number of field-level error entries retained by `ProblemDetails::parse`.
pub let max_problem_field_errors : Int32 = 100

///|
let max_decode_passes : Int32 = 6

///|
let post_verify_decode_passes : Int32 = 2

///|
let secret_prefixes : FixedArray[String] = [
  "sk_live_", "sk_test_", "rs_live_", "rs_test_", "pk_live_", "pk_test_", "rk_live_",
  "rk_test_", "whsec_",
]

///|
let auth_schemes : FixedArray[String] = ["hmac-sha256", "bearer", "basic"]

///|
/// Returns the canonical HTTP headers for RFC 9457 `ProblemDetails` responses:
/// - `Content-Type: application/problem+json; charset=utf-8`
/// - `X-Content-Type-Options: nosniff`
/// - `Cache-Control: no-store`
pub fn problem_response_headers() -> Array[(String, String)] {
  [
    ("Content-Type", problem_content_type),
    ("X-Content-Type-Options", "nosniff"),
    ("Cache-Control", "no-store"),
  ]
}

///|
/// Strips ASCII C0 controls, DEL (`0x7F`), Unicode C1 controls (`U+0080..=U+009F`),
/// and Unicode line/paragraph separators (`U+2028`, `U+2029`) safely.
pub fn strip_control_chars(input : String) -> String {
  let sb = StringBuilder::StringBuilder(capacity=input.length())
  for ch in input {
    let cp = ch.to_int()
    let is_ctrl = cp < 0x20 ||
      cp == 0x7f ||
      (cp >= 0x80 && cp <= 0x9f) ||
      cp == 0x2028 ||
      cp == 0x2029
    if !is_ctrl {
      sb.write_char(ch)
    }
  }
  sb.to_string()
}

///|
fn is_ascii_hex_byte(b : Int32) -> Bool {
  (b >= 0x30 && b <= 0x39) ||
  (b >= 0x61 && b <= 0x66) ||
  (b >= 0x41 && b <= 0x46)
}

///|
/// Returns the byte length of an authorization scheme-to-credential separator at `idx`
/// (ASCII controls/whitespace, `+`, or UTF-8 non-ASCII whitespace / zero-width format chars),
/// or `0` if `bytes[idx..]` does not begin with a separator.
fn auth_sep_step(bytes : Array[Byte], idx : Int32) -> Int32 {
  let len = bytes.length()
  if idx >= len {
    return 0
  }
  let b0 = bytes[idx].to_int()
  if b0 <= 0x20 || b0 == 0x2b {
    return 1
  }
  if b0 == 0xc2 && idx + 1 < len && bytes[idx + 1].to_int() == 0xa0 {
    return 2
  }
  if idx + 2 < len {
    let b1 = bytes[idx + 1].to_int()
    let b2 = bytes[idx + 2].to_int()
    if b0 == 0xe2 &&
      b1 == 0x80 &&
      ((b2 >= 0x80 && b2 <= 0x8f) || b2 == 0xa8 || b2 == 0xa9 || b2 == 0xaf) {
      return 3
    }
    if b0 == 0xe2 && b1 == 0x81 && (b2 == 0x9f || b2 == 0xa0) {
      return 3
    }
    if b0 == 0xe3 && b1 == 0x80 && b2 == 0x80 {
      return 3
    }
    if b0 == 0xef && b1 == 0xbb && b2 == 0xbf {
      return 3
    }
  }
  0
}

///|
fn is_secret_token_byte(b : Int32) -> Bool {
  if b < 0x21 || b > 0x7e {
    return false
  }
  match b {
    0x22
    | 0x27
    | 0x60
    | 0x2c
    | 0x3b
    | 0x26
    | 0x3c
    | 0x3e
    | 0x5c
    | 0x7b
    | 0x7d
    | 0x5b
    | 0x5d
    | 0x28
    | 0x29
    | 0x3a
    | 0x3f
    | 0x25 => false
    _ => true
  }
}

///|
fn bytes_to_ascii_lower_array(src : Array[Byte]) -> Array[Byte] {
  let len = src.length()
  let out : Array[Byte] = Array(capacity=len)
  for i = 0; i < len; i = i + 1 {
    let b = src[i].to_int()
    if b >= 0x41 && b <= 0x5a {
      out.push((b + 32).to_byte())
    } else {
      out.push(src[i])
    }
  }
  out
}

///|
fn build_kmp_lps(needle : Bytes) -> Array[Int32] {
  let m = needle.length()
  let lps : Array[Int32] = Array::make(m, 0)
  let mut len = 0
  let mut i = 1
  while i < m {
    if needle[i] == needle[len] {
      len = len + 1
      lps[i] = len
      i = i + 1
    } else if len != 0 {
      len = lps[len - 1]
    } else {
      lps[i] = 0
      i = i + 1
    }
  }
  lps
}

///|
fn find_all_kmp(haystack : Array[Byte], needle : Bytes) -> Array[Int32] {
  let n = haystack.length()
  let m = needle.length()
  let hits : Array[Int32] = []
  if m == 0 || m > n {
    return hits
  }
  let lps = build_kmp_lps(needle)
  let mut i = 0
  let mut j = 0
  while i < n {
    if haystack[i] == needle[j] {
      i = i + 1
      j = j + 1
      if j == m {
        hits.push(i - m)
        j = 0
      }
    } else if j != 0 {
      j = lps[j - 1]
    } else {
      i = i + 1
    }
  }
  hits
}

///|
fn matches_bytes_at(
  haystack : Array[Byte],
  start : Int32,
  needle : Bytes,
) -> Bool {
  let m = needle.length()
  if start < 0 || start + m > haystack.length() {
    return false
  }
  for k = 0; k < m; k = k + 1 {
    if haystack[start + k] != needle[k] {
      return false
    }
  }
  true
}

///|
fn json_escape_secret(secret : String) -> String {
  let sb = StringBuilder::StringBuilder(capacity=secret.length())
  for ch in secret {
    match ch {
      '\\' => sb.write_string("\\\\")
      '"' => sb.write_string("\\\"")
      '\n' => sb.write_string("\\n")
      '\r' => sb.write_string("\\r")
      '\t' => sb.write_string("\\t")
      _ => sb.write_char(ch)
    }
  }
  sb.to_string()
}

///|
fn collect_literal_spans(
  haystack : Array[Byte],
  lower_haystack : Array[Byte],
  needle : String,
  case_insensitive : Bool,
  starts : Array[Int32],
  ends : Array[Int32],
  spans : Array[(Int32, Int32)],
) -> Unit {
  if needle.length() == 0 {
    return
  }
  let search_n = if case_insensitive {
    @utf8.encode(ascii_to_lower(needle))
  } else {
    @utf8.encode(needle)
  }
  let m = search_n.length()
  if m == 0 || m > haystack.length() {
    return
  }
  let search_h = if case_insensitive { lower_haystack } else { haystack }
  let hits = find_all_kmp(search_h, search_n)
  for idx in hits {
    spans.push((starts[idx], ends[idx + m - 1]))
  }
}

///|
fn collect_prefixed_tokens(
  bytes : Array[Byte],
  lower : Array[Byte],
  starts : Array[Int32],
  ends : Array[Int32],
  spans : Array[(Int32, Int32)],
) -> Unit {
  let len = bytes.length()
  for prefix in secret_prefixes {
    let pbytes = @utf8.encode(prefix)
    let plen = pbytes.length()
    let mut i = 0
    while i + plen <= len {
      if matches_bytes_at(lower, i, pbytes) {
        let prev_ok = i == 0 || !is_ascii_alnum(bytes[i - 1].to_int())
        if prev_ok {
          let mut j = i + plen
          while j < len {
            let b = bytes[j].to_int()
            if is_secret_token_byte(b) {
              j = j + 1
            } else if b == 0x25 {
              match parse_hex_u8(bytes, j + 1) {
                Some(cp) =>
                  if is_secret_token_byte(cp) || cp >= 0x80 {
                    j = j + 3
                  } else {
                    break
                  }
                None => break
              }
            } else {
              break
            }
          }
          if j > i + plen {
            spans.push((starts[i], ends[j - 1]))
            i = j
          } else {
            i = i + plen
          }
        } else {
          i = i + plen
        }
      } else {
        i = i + 1
      }
    }
  }
}

///|
fn bytes_slice_equals(
  arr : Array[Byte],
  start : Int32,
  end : Int32,
  expected : Bytes,
) -> Bool {
  if end - start != expected.length() {
    return false
  }
  for k = 0; k < expected.length(); k = k + 1 {
    if arr[start + k] != expected[k] {
      return false
    }
  }
  true
}

///|
fn bytes_slice_starts_with(
  arr : Array[Byte],
  start : Int32,
  end : Int32,
  prefix : Bytes,
) -> Bool {
  if end - start < prefix.length() {
    return false
  }
  for k = 0; k < prefix.length(); k = k + 1 {
    if arr[start + k] != prefix[k] {
      return false
    }
  }
  true
}

///|
fn collect_auth_header_spans(
  bytes : Array[Byte],
  lower : Array[Byte],
  starts : Array[Int32],
  ends : Array[Int32],
  spans : Array[(Int32, Int32)],
  skip_redacted : Bool,
) -> Unit {
  let len = bytes.length()
  let redacted_bytes = @utf8.encode(redacted)
  let realm_eq_bytes = @utf8.encode("realm=")
  let realm_bytes = @utf8.encode("realm")
  for scheme in auth_schemes {
    let sbytes = @utf8.encode(scheme)
    let slen = sbytes.length()
    let is_basic = scheme == "basic"
    let mut i = 0
    while i + slen <= len {
      if matches_bytes_at(lower, i, sbytes) {
        let prev_ok = i == 0 || !is_ascii_alnum(bytes[i - 1].to_int())
        if !prev_ok {
          i = i + slen
          continue
        }
        let mut j = i + slen
        let ws_start = j
        while j < len {
          let step = auth_sep_step(bytes, j)
          if step > 0 {
            j = j + step
          } else {
            break
          }
        }
        let mut next_i = if j > i + slen { j } else { i + slen }
        if j > ws_start && j < len {
          let mut quoted = false
          if bytes[j] == b'"' || bytes[j] == b'\'' {
            quoted = true
            j = j + 1
          } else if bytes[j] == b'\\' &&
            j + 1 < len &&
            (bytes[j + 1] == b'"' || bytes[j + 1] == b'\'') {
            quoted = true
            j = j + 2
          }
          let tok_start = j
          while j < len {
            let b = bytes[j].to_int()
            if b <= 0x20 ||
              b == 0x22 ||
              b == 0x27 ||
              b == 0x2c ||
              b == 0x3b ||
              b == 0x26 ||
              b == 0x3c ||
              b == 0x3e ||
              b == 0x5c ||
              b == 0x7d ||
              auth_sep_step(bytes, j) > 1 {
              break
            }
            j = j + 1
          }
          if j > tok_start {
            let mut is_basic_realm = false
            if is_basic && !quoted {
              if bytes_slice_starts_with(lower, tok_start, j, realm_eq_bytes) {
                is_basic_realm = true
              } else if bytes_slice_equals(lower, tok_start, j, realm_bytes) {
                let mut k = j
                while k < len && (bytes[k] == b' ' || bytes[k] == b'\t') {
                  k = k + 1
                }
                if k < len && bytes[k] == b'=' {
                  is_basic_realm = true
                }
              }
            }
            let is_redacted_marker = skip_redacted &&
              bytes_slice_equals(bytes, tok_start, j, redacted_bytes)
            if !is_basic_realm && !is_redacted_marker {
              spans.push((starts[tok_start], ends[j - 1]))
            }
          }
          next_i = if j > i + slen { j } else { i + slen }
          if j > tok_start &&
            j - tok_start >= slen &&
            matches_bytes_at(lower, j - slen, sbytes) &&
            (
              j - tok_start == slen ||
              !is_ascii_alnum(bytes[j - slen - 1].to_int())
            ) {
            next_i = j - slen
          }
        }
        i = next_i
      } else {
        i = i + 1
      }
    }
  }
}

///|
fn parse_sig_segment(
  bytes : Array[Byte],
  lower : Array[Byte],
  start : Int32,
) -> (Bool, Int32, Int32)? {
  let len = bytes.length()
  if start + 2 < len && lower[start] == b't' && lower[start + 1] == b'=' {
    let mut j = start + 2
    while j < len && is_ascii_digit(bytes[j].to_int()) {
      j = j + 1
    }
    if j > start + 2 {
      return Some((true, 0, j))
    }
  } else if start + 3 < len &&
    lower[start] == b'v' &&
    lower[start + 1] == b'1' &&
    lower[start + 2] == b'=' {
    let val_start = start + 3
    let mut j = val_start
    let mut all_hex = true
    let mut leading_hex_len = 0
    while j < len && is_ascii_alnum(bytes[j].to_int()) {
      if all_hex {
        if is_ascii_hex_byte(lower[j].to_int()) {
          leading_hex_len = leading_hex_len + 1
        } else {
          all_hex = false
        }
      }
      j = j + 1
    }
    if j > val_start {
      return Some((false, leading_hex_len, j))
    }
  }
  None
}

///|
fn collect_webhook_sig_spans(
  bytes : Array[Byte],
  lower : Array[Byte],
  starts : Array[Int32],
  ends : Array[Int32],
  spans : Array[(Int32, Int32)],
) -> Unit {
  let len = bytes.length()
  let mut i = 0
  while i + 2 < len {
    let prev_ok = i == 0 || !is_ascii_alnum(bytes[i - 1].to_int())
    if prev_ok {
      match parse_sig_segment(bytes, lower, i) {
        Some((first_is_t, first_hex_len, initial_cur)) => {
          let mut cur = initial_cur
          let mut has_t = first_is_t
          let mut max_v1_hex = first_hex_len
          let mut cluster_end = cur
          while true {
            let mut next = cur
            if next >= len || bytes[next] != b',' {
              break
            }
            next = next + 1
            while next < len && (bytes[next] == b' ' || bytes[next] == b'\t') {
              next = next + 1
            }
            match parse_sig_segment(bytes, lower, next) {
              Some((seg_is_t, seg_hex_len, seg_end)) => {
                if seg_is_t {
                  has_t = true
                }
                if seg_hex_len > max_v1_hex {
                  max_v1_hex = seg_hex_len
                }
                cluster_end = seg_end
                cur = seg_end
              }
              None => break
            }
          }
          if (has_t && max_v1_hex >= 8) || max_v1_hex >= 16 {
            spans.push((starts[i], ends[cluster_end - 1]))
            i = cluster_end
          } else {
            i = cur
          }
        }
        None => i = i + 1
      }
    } else {
      i = i + 1
    }
  }
}

///|
fn build_decoded_states(
  raw : Bytes,
  max_passes : Int32,
) -> (Array[SpanDecoded], Bool) {
  let initial = SpanDecoded::identity(raw)
  let states : Array[SpanDecoded] = [initial]
  let mut has_escape_char = false
  for i = 0; i < raw.length(); i = i + 1 {
    if raw[i] == b'%' || raw[i] == b'\\' {
      has_escape_char = true
      break
    }
  }
  if !has_escape_char {
    return (states, true)
  }
  let mut converged = false
  for _p = 0; _p < max_passes; _p = _p + 1 {
    let last = states[states.length() - 1]
    let (next, changed) = last.decode_one_pass()
    if !changed {
      converged = true
      break
    }
    states.push(next)
  }
  if !converged {
    let last = states[states.length() - 1]
    let (_, still_changing) = last.decode_one_pass()
    converged = !still_changing
  }
  (states, converged)
}

///|
fn normalize_extra_secrets(extra_secrets : Array[String]) -> Array[String] {
  let filtered : Array[String] = []
  for s in extra_secrets {
    if s.length() > 0 {
      filtered.push(s)
    }
  }
  filtered.sort_by(fn(a, b) {
    let len_cmp = b.length().compare(a.length())
    if len_cmp != 0 {
      len_cmp
    } else {
      a.lexical_compare(b)
    }
  })
  let out : Array[String] = []
  for s in filtered {
    if out.length() == 0 || out[out.length() - 1] != s {
      out.push(s)
    }
  }
  out
}

///|
fn collect_all_spans(
  states : Array[SpanDecoded],
  extra_secrets : Array[String],
  skip_redacted : Bool,
) -> Array[(Int32, Int32)] {
  let spans : Array[(Int32, Int32)] = []
  for state in states {
    let lower = bytes_to_ascii_lower_array(state.bytes)
    for sec in extra_secrets {
      collect_literal_spans(
        state.bytes,
        lower,
        sec,
        false,
        state.starts,
        state.ends,
        spans,
      )
      let jesc = json_escape_secret(sec)
      if jesc != sec {
        collect_literal_spans(
          state.bytes,
          lower,
          jesc,
          false,
          state.starts,
          state.ends,
          spans,
        )
      }
      let uenc = rfc3986_encode(sec)
      if uenc != sec {
        collect_literal_spans(
          state.bytes,
          lower,
          uenc,
          true,
          state.starts,
          state.ends,
          spans,
        )
        let form_enc = uenc.replace_all(old="%20", new="+")
        if form_enc != uenc {
          collect_literal_spans(
            state.bytes,
            lower,
            form_enc,
            true,
            state.starts,
            state.ends,
            spans,
          )
        }
      }
      if sec.contains("_") {
        let pct_under = sec.replace_all(old="_", new="%5F")
        collect_literal_spans(
          state.bytes,
          lower,
          pct_under,
          true,
          state.starts,
          state.ends,
          spans,
        )
      }
    }
    collect_auth_header_spans(
      state.bytes,
      lower,
      state.starts,
      state.ends,
      spans,
      skip_redacted,
    )
    collect_prefixed_tokens(state.bytes, lower, state.starts, state.ends, spans)
    collect_webhook_sig_spans(
      state.bytes,
      lower,
      state.starts,
      state.ends,
      spans,
    )
  }
  spans
}

///|
fn expand_to_utf8_boundaries(
  raw : Bytes,
  start : Int32,
  end : Int32,
) -> (Int32, Int32) {
  let len = raw.length()
  let mut s = if start < 0 { 0 } else if start > len { len } else { start }
  let mut e = if end < 0 { 0 } else if end > len { len } else { end }
  while s > 0 && (raw[s].to_int() & 0xc0) == 0x80 {
    s = s - 1
  }
  while e < len && (raw[e].to_int() & 0xc0) == 0x80 {
    e = e + 1
  }
  (s, e)
}

///|
fn merge_spans(
  raw : Bytes,
  spans : Array[(Int32, Int32)],
) -> Array[(Int32, Int32)] {
  let normalized : Array[(Int32, Int32)] = []
  for pair in spans {
    let (s, e) = pair
    if e > s {
      normalized.push(expand_to_utf8_boundaries(raw, s, e))
    }
  }
  if normalized.length() == 0 {
    return []
  }
  normalized.sort_by(fn(a, b) {
    let c0 = a.0.compare(b.0)
    if c0 != 0 {
      c0
    } else {
      b.1.compare(a.1)
    }
  })
  let merged : Array[(Int32, Int32)] = []
  let mut cur_s = normalized[0].0
  let mut cur_e = normalized[0].1
  for i = 1; i < normalized.length(); i = i + 1 {
    let (s, e) = normalized[i]
    if s <= cur_e {
      if e > cur_e {
        cur_e = e
      }
    } else {
      merged.push((cur_s, cur_e))
      cur_s = s
      cur_e = e
    }
  }
  merged.push((cur_s, cur_e))
  merged
}

///|
fn append_bytes_range(
  out : Array[Byte],
  src : Bytes,
  start : Int32,
  end : Int32,
) -> Unit {
  for i = start; i < end; i = i + 1 {
    out.push(src[i])
  }
}

///|
/// Fail-closed linear-time (`O(N)`) secret redactor.
///
/// Redacts raw and obfuscated Paymos keys (`sk_*`, `rs_*`, `pk_*`, `rk_*`, `whsec_*`),
/// `HMAC-SHA256`, `Bearer`, and `Basic` authorization credentials (preserving
/// `Basic realm="..."`), `t=` / `v1=` webhook signatures in any order, and any
/// caller-provided `extra_secrets` across raw text, multi-pass `%XX`, `\xXX`,
/// `\uXXXX`, `\u{...}`, `\UXXXXXXXX`, and control-character splicing.
/// Fails closed to `[REDACTED]` if deeply nested encodings refuse to converge or
/// any secret survives unconditional post-redaction verification.
pub fn redact_secrets(
  input : String,
  extra_secrets~ : Array[String] = [],
) -> String {
  if input.length() == 0 {
    return ""
  }
  let secrets = normalize_extra_secrets(extra_secrets)
  let raw = @utf8.encode(input)
  let (states, converged) = build_decoded_states(raw, max_decode_passes)
  if !converged {
    return redacted
  }
  let spans = collect_all_spans(states, secrets, false)
  let candidate = if spans.length() == 0 {
    strip_control_chars(input)
  } else {
    let merged = merge_spans(raw, spans)
    let out_bytes : Array[Byte] = Array(capacity=raw.length())
    let redacted_bytes = @utf8.encode(redacted)
    let mut cursor = 0
    for pair in merged {
      let (s, e) = pair
      if s > cursor {
        append_bytes_range(out_bytes, raw, cursor, s)
      }
      append_bytes_range(out_bytes, redacted_bytes, 0, redacted_bytes.length())
      cursor = e
    }
    if cursor < raw.length() {
      append_bytes_range(out_bytes, raw, cursor, raw.length())
    }
    let replaced = @utf8.decode_lossy(Bytes::from_array(out_bytes))
    strip_control_chars(replaced)
  }

  // Unconditional post-redaction verification defeats control-character splicing
  // (e.g. `s\nk_live_...`, `w\x00hsec_...`, `sk_\u{2028}live_...`) and residual escapes.
  let verify_raw = @utf8.encode(candidate)
  let (verify_states, verify_converged) = build_decoded_states(
    verify_raw, post_verify_decode_passes,
  )
  let residual = collect_all_spans(verify_states, secrets, true)
  if residual.length() > 0 {
    return redacted
  }
  if !verify_converged {
    let (deep_states, deep_converged) = build_decoded_states(
      verify_raw, max_decode_passes,
    )
    if !deep_converged ||
      collect_all_spans(deep_states, secrets, true).length() > 0 {
      return redacted
    }
  }
  candidate
}

///|
/// Redacts all secrets on the FULL input first, then truncates safely to at most
/// `max_bytes` UTF-8 bytes without ever splitting `[REDACTED]` or a multi-byte
/// UTF-8 / UTF-16 sequence.
pub fn redact_and_truncate(
  input : String,
  max_bytes : Int32,
  extra_secrets~ : Array[String] = [],
) -> String {
  let clean = redact_secrets(input, extra_secrets~)
  let raw = @utf8.encode(clean)
  if raw.length() <= max_bytes {
    return clean
  }
  if max_bytes <= 0 {
    return ""
  }
  if max_bytes < 4 {
    return "...".unsafe_substring(start=0, end=max_bytes)
  }
  let mut cut = max_bytes - 3
  while cut > 0 && (raw[cut].to_int() & 0xc0) == 0x80 {
    cut = cut - 1
  }
  let raw_arr : Array[Byte] = Array(capacity=raw.length())
  for i = 0; i < raw.length(); i = i + 1 {
    raw_arr.push(raw[i])
  }
  let redacted_bytes = @utf8.encode(redacted)
  let rlen = redacted_bytes.length()
  let hits = find_all_kmp(raw_arr, redacted_bytes)
  for s in hits {
    let e = s + rlen
    if s < cut && cut < e {
      if s == 0 {
        return if max_bytes >= rlen { redacted } else { "..." }
      }
      cut = s
      break
    }
  }
  if cut == 0 {
    return "..."
  }
  let out_bytes : Array[Byte] = Array(capacity=cut)
  append_bytes_range(out_bytes, raw, 0, cut)
  @utf8.decode_lossy(Bytes::from_array(out_bytes)) + "..."
}

///|
/// One field-level validation error inside an RFC 9457 `ProblemDetails` document.
#derive(Eq, Debug)
pub(all) struct ProblemFieldError {
  code : String?
  field : String?
  message : String?
}

///|
/// Strict RFC 9457 `ProblemDetails` error envelope.
#derive(Eq)
pub(all) struct ProblemDetails {
  type_uri : String
  title : String
  status : Int32
  detail : String
  code : String?
  field : String?
  trace_id : String?
  errors : Array[ProblemFieldError]
}

///|
pub impl Show for ProblemDetails with fn output(self, logger) {
  logger.write_string("HTTP ")
  logger.write_string(self.status.to_string())
  logger.write_string(" ")
  logger.write_string(self.title)
  match self.code {
    Some(c) => {
      logger.write_string(" [")
      logger.write_string(c)
      logger.write_string("]")
    }
    None => ()
  }
  if self.detail.length() > 0 {
    logger.write_string(": ")
    logger.write_string(self.detail)
  }
}

///|
pub impl Debug for ProblemDetails with fn to_repr(self) {
  Repr(Show::to_string(self))
}

///|
fn sanitize_problem_code(
  code : String,
  extra_secrets : Array[String],
) -> String {
  if code.length() == 0 {
    return "client_error"
  }
  let redacted_code = redact_and_truncate(code, 128, extra_secrets~)
  if redacted_code == redacted || redacted_code.contains(redacted) {
    return "client_error"
  }
  let sb = StringBuilder::StringBuilder(capacity=redacted_code.length())
  for i = 0; i < redacted_code.length(); i = i + 1 {
    let u = redacted_code[i].to_int()
    if is_ascii_alnum(u) || u == 0x5f || u == 0x2d || u == 0x2e {
      sb.write_char(Int32::unsafe_to_char(u))
    }
  }
  let clean = sb.to_string()
  if clean.length() == 0 {
    "client_error"
  } else {
    clean
  }
}

///|
/// Constructs a redacted RFC 9457 `ProblemDetails` value with a canonical Paymos error type URI.
pub fn ProblemDetails::new(
  code : String,
  status : Int32,
  title : String,
  detail : String,
  field~ : String? = None,
  extra_secrets~ : Array[String] = [],
) -> ProblemDetails {
  let clean_code = sanitize_problem_code(code, extra_secrets)
  let clean_field = match field {
    Some(f) => Some(redact_and_truncate(f, 128, extra_secrets~))
    None => None
  }
  {
    type_uri: problem_type_base + clean_code,
    title: redact_and_truncate(title, 128, extra_secrets~),
    status,
    detail: redact_and_truncate(
      detail,
      default_max_diagnostic_length,
      extra_secrets~,
    ),
    code: Some(clean_code),
    field: clean_field,
    trace_id: None,
    errors: [],
  }
}

///|
/// Returns the canonical Paymos error category for this problem's HTTP status code.
pub fn ProblemDetails::category(self : ProblemDetails) -> String {
  error_category_for_status(self.status)
}

///|
/// Returns the first field-level validation error, if any, without unchecked indexing.
pub fn ProblemDetails::first_field_error(
  self : ProblemDetails,
) -> ProblemFieldError? {
  match self.errors {
    [first, ..] => Some(first)
    [] => None
  }
}

///|
fn json_opt_string(map : Map[String, Json], key : String) -> String? {
  match map.get(key) {
    Some(Json::String(s)) => Some(s)
    _ => None
  }
}

///|
fn json_exact_int(val : Json) -> Int32? {
  match val {
    Json::Number(n, ..) => {
      let i = n.to_int()
      if i.to_double() == n {
        Some(i)
      } else {
        None
      }
    }
    _ => None
  }
}

///|
/// Parses an RFC 9457 JSON response body (supporting both flat and multi-error forms),
/// redacting every string field before truncating strictly within `max_len` UTF-8 bytes.
pub fn ProblemDetails::parse(
  raw_body : String,
  fallback_status : Int32,
  extra_secrets~ : Array[String] = [],
  max_len~ : Int32 = default_max_diagnostic_length,
) -> ProblemDetails {
  let short_limit = if max_len < 128 { max_len } else { 128 }
  let uri_limit = if max_len < 256 { max_len } else { 256 }
  if raw_body.trim().length() == 0 {
    return {
      type_uri: redact_and_truncate("about:blank", uri_limit, extra_secrets~),
      title: redact_and_truncate("HTTP Error", short_limit, extra_secrets~),
      status: fallback_status,
      detail: redact_and_truncate(
        "Empty error response.",
        max_len,
        extra_secrets~,
      ),
      code: None,
      field: None,
      trace_id: None,
      errors: [],
    }
  }
  let parsed : Json? = Some(@json.parse(raw_body)) catch { _ => None }
  let map = match parsed {
    Some(Json::Object(m)) => m
    _ =>
      return {
        type_uri: redact_and_truncate("about:blank", uri_limit, extra_secrets~),
        title: redact_and_truncate("HTTP Error", short_limit, extra_secrets~),
        status: fallback_status,
        detail: redact_and_truncate(
          "Non-JSON error response.",
          max_len,
          extra_secrets~,
        ),
        code: None,
        field: None,
        trace_id: None,
        errors: [],
      }
  }
  let status = match map.get("status") {
    Some(v) =>
      match json_exact_int(v) {
        Some(s) if s >= 400 && s <= 599 => s
        _ => fallback_status
      }
    None => fallback_status
  }
  let type_uri = match json_opt_string(map, "type") {
    Some(s) => redact_and_truncate(s, uri_limit, extra_secrets~)
    None => redact_and_truncate("about:blank", uri_limit, extra_secrets~)
  }
  let title = match json_opt_string(map, "title") {
    Some(s) => redact_and_truncate(s, short_limit, extra_secrets~)
    None => redact_and_truncate("HTTP Error", short_limit, extra_secrets~)
  }
  let detail = match json_opt_string(map, "detail") {
    Some(s) => redact_and_truncate(s, max_len, extra_secrets~)
    None => ""
  }
  let code = match json_opt_string(map, "code") {
    Some(s) => Some(redact_and_truncate(s, short_limit, extra_secrets~))
    None => None
  }
  let field = match json_opt_string(map, "field") {
    Some(s) => Some(redact_and_truncate(s, short_limit, extra_secrets~))
    None => None
  }
  let trace_id = match json_opt_string(map, "trace_id") {
    Some(s) => Some(redact_and_truncate(s, short_limit, extra_secrets~))
    None => None
  }
  let field_errors : Array[ProblemFieldError] = []
  match map.get("errors") {
    Some(Json::Array(items)) =>
      for item in items {
        if field_errors.length() >= max_problem_field_errors {
          break
        }
        match item {
          Json::Object(entry) =>
            field_errors.push({
              code: match json_opt_string(entry, "code") {
                Some(s) =>
                  Some(redact_and_truncate(s, short_limit, extra_secrets~))
                None => None
              },
              field: match json_opt_string(entry, "field") {
                Some(s) =>
                  Some(redact_and_truncate(s, short_limit, extra_secrets~))
                None => None
              },
              message: match json_opt_string(entry, "message") {
                Some(s) => Some(redact_and_truncate(s, max_len, extra_secrets~))
                None => None
              },
            })
          _ => ()
        }
      }
    _ => ()
  }
  {
    type_uri,
    title,
    status,
    detail,
    code,
    field,
    trace_id,
    errors: field_errors,
  }
}
