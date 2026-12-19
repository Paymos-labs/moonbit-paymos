///|
/// Pure MoonBit zero-dependency cryptographic and encoding primitives.
///
/// Implements RFC 6234 / FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64,
/// lowercase hex encoding, non-short-circuiting constant-time byte comparison,
/// strict UTF-16/UTF-8 helpers, RFC 3986 percent-encoding, and single-pass O(N)
/// percent/escape decoding with original UTF-8 byte-span tracking.

///|
let sha256_k : FixedArray[UInt32] = [
  0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
  0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
  0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
  0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
  0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
  0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
  0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
  0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
  0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
  0xc67178f2U,
]

///|
let hex_lower_chars : FixedArray[Char] = [
  '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
]

///|
let hex_upper_chars : FixedArray[Char] = [
  '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
]

///|
let base64_chars : FixedArray[Char] = [
  'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P',
  'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f',
  'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v',
  'w', 'x', 'y', 'z', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '+', '/',
]

///|
fn rotr32(x : UInt32, n : Int32) -> UInt32 {
  (x >> n) | (x << (32 - n))
}

///|
fn read_be_u32_bytes(data : Bytes, offset : Int32) -> UInt32 {
  (data[offset].to_uint() << 24) |
  (data[offset + 1].to_uint() << 16) |
  (data[offset + 2].to_uint() << 8) |
  data[offset + 3].to_uint()
}

///|
fn read_be_u32_fixed(data : FixedArray[Byte], offset : Int32) -> UInt32 {
  (data[offset].to_uint() << 24) |
  (data[offset + 1].to_uint() << 16) |
  (data[offset + 2].to_uint() << 8) |
  data[offset + 3].to_uint()
}

///|
fn sha256_compress_words(
  state : FixedArray[UInt32],
  w : FixedArray[UInt32],
) -> Unit {
  for i = 16; i < 64; i = i + 1 {
    let w15 = w[i - 15]
    let w2 = w[i - 2]
    let s0 = rotr32(w15, 7) ^ rotr32(w15, 18) ^ (w15 >> 3)
    let s1 = rotr32(w2, 17) ^ rotr32(w2, 19) ^ (w2 >> 10)
    w[i] = w[i - 16] + s0 + w[i - 7] + s1
  }
  let mut a = state[0]
  let mut b = state[1]
  let mut c = state[2]
  let mut d = state[3]
  let mut e = state[4]
  let mut f = state[5]
  let mut g = state[6]
  let mut h = state[7]
  for i = 0; i < 64; i = i + 1 {
    let s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)
    let ch = (e & f) ^ (e.lnot() & g)
    let temp1 = h + s1 + ch + sha256_k[i] + w[i]
    let s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)
    let maj = (a & b) ^ (a & c) ^ (b & c)
    let temp2 = s0 + maj
    h = g
    g = f
    f = e
    e = d + temp1
    d = c
    c = b
    b = a
    a = temp1 + temp2
  }
  state[0] = state[0] + a
  state[1] = state[1] + b
  state[2] = state[2] + c
  state[3] = state[3] + d
  state[4] = state[4] + e
  state[5] = state[5] + f
  state[6] = state[6] + g
  state[7] = state[7] + h
}

///|
/// Computes the RFC 6234 / FIPS 180-4 SHA-256 digest of `data` as 32 raw bytes.
pub fn sha256(data : Bytes) -> Bytes {
  let state : FixedArray[UInt32] = [
    0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU, 0x510e527fU, 0x9b05688cU,
    0x1f83d9abU, 0x5be0cd19U,
  ]
  let w : FixedArray[UInt32] = FixedArray::make(64, 0U)
  let len = data.length()
  let mut offset = 0
  while len - offset >= 64 {
    for i = 0; i < 16; i = i + 1 {
      w[i] = read_be_u32_bytes(data, offset + i * 4)
    }
    sha256_compress_words(state, w)
    offset = offset + 64
  }
  let rem = len - offset
  let tail : FixedArray[Byte] = FixedArray::make(128, b'\x00')
  for i = 0; i < rem; i = i + 1 {
    tail[i] = data[offset + i]
  }
  tail[rem] = b'\x80'
  let total_tail = if rem < 56 { 64 } else { 128 }
  let bit_len : UInt64 = len.to_uint64() * 8UL
  tail[total_tail - 8] = ((bit_len >> 56) & 0xffUL).to_byte()
  tail[total_tail - 7] = ((bit_len >> 48) & 0xffUL).to_byte()
  tail[total_tail - 6] = ((bit_len >> 40) & 0xffUL).to_byte()
  tail[total_tail - 5] = ((bit_len >> 32) & 0xffUL).to_byte()
  tail[total_tail - 4] = ((bit_len >> 24) & 0xffUL).to_byte()
  tail[total_tail - 3] = ((bit_len >> 16) & 0xffUL).to_byte()
  tail[total_tail - 2] = ((bit_len >> 8) & 0xffUL).to_byte()
  tail[total_tail - 1] = (bit_len & 0xffUL).to_byte()

  for i = 0; i < 16; i = i + 1 {
    w[i] = read_be_u32_fixed(tail, i * 4)
  }
  sha256_compress_words(state, w)
  if total_tail == 128 {
    for i = 0; i < 16; i = i + 1 {
      w[i] = read_be_u32_fixed(tail, 64 + i * 4)
    }
    sha256_compress_words(state, w)
  }
  let out : FixedArray[Byte] = FixedArray::make(32, b'\x00')
  for i = 0; i < 8; i = i + 1 {
    let word = state[i]
    out[i * 4] = ((word >> 24) & 0xffU).to_byte()
    out[i * 4 + 1] = ((word >> 16) & 0xffU).to_byte()
    out[i * 4 + 2] = ((word >> 8) & 0xffU).to_byte()
    out[i * 4 + 3] = (word & 0xffU).to_byte()
  }
  Bytes::from_array(out)
}

///|
/// Encodes raw bytes as lowercase hexadecimal.
pub fn hex_encode_lower(data : Bytes) -> String {
  let sb = StringBuilder::StringBuilder(capacity=data.length() * 2)
  for i = 0; i < data.length(); i = i + 1 {
    let b = data[i].to_int()
    sb.write_char(hex_lower_chars[(b >> 4) & 0x0f])
    sb.write_char(hex_lower_chars[b & 0x0f])
  }
  sb.to_string()
}

///|
/// Computes the lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data : Bytes) -> String {
  hex_encode_lower(sha256(data))
}

///|
/// Computes the canonical Paymos request body hash.
///
/// Returns the empty string `""` when `body` is empty (never `sha256("")`),
/// and lowercase hex SHA-256 of the exact body bytes otherwise.
pub fn sha256_body_hash(body : Bytes) -> String {
  if body.length() == 0 {
    ""
  } else {
    sha256_hex(body)
  }
}

///|
/// Computes the RFC 2104 HMAC-SHA256 authentication code of `data` under `key`.
pub fn hmac_sha256(key : Bytes, data : Bytes) -> Bytes {
  let key_block : FixedArray[Byte] = FixedArray::make(64, b'\x00')
  if key.length() > 64 {
    let hashed = sha256(key)
    for i = 0; i < 32; i = i + 1 {
      key_block[i] = hashed[i]
    }
  } else {
    for i = 0; i < key.length(); i = i + 1 {
      key_block[i] = key[i]
    }
  }
  let inner : FixedArray[Byte] = FixedArray::make(64 + data.length(), b'\x00')
  for i = 0; i < 64; i = i + 1 {
    inner[i] = (key_block[i].to_int() ^ 0x36).to_byte()
  }
  for i = 0; i < data.length(); i = i + 1 {
    inner[64 + i] = data[i]
  }
  let inner_hash = sha256(Bytes::from_array(inner))

  let outer : FixedArray[Byte] = FixedArray::make(96, b'\x00')
  for i = 0; i < 64; i = i + 1 {
    outer[i] = (key_block[i].to_int() ^ 0x5c).to_byte()
  }
  for i = 0; i < 32; i = i + 1 {
    outer[64 + i] = inner_hash[i]
  }
  sha256(Bytes::from_array(outer))
}

///|
/// Computes the lowercase hex HMAC-SHA256 of `data` under `key`.
pub fn hmac_sha256_hex(key : Bytes, data : Bytes) -> String {
  hex_encode_lower(hmac_sha256(key, data))
}

///|
/// Encodes raw bytes using standard RFC 4648 Base64 with `=` padding.
pub fn base64_encode(data : Bytes) -> String {
  let len = data.length()
  if len == 0 {
    return ""
  }
  let sb = StringBuilder::StringBuilder(capacity=(len + 2) / 3 * 4)
  let mut i = 0
  while len - i >= 3 {
    let n = (data[i].to_int() << 16) |
      (data[i + 1].to_int() << 8) |
      data[i + 2].to_int()
    sb.write_char(base64_chars[(n >> 18) & 0x3f])
    sb.write_char(base64_chars[(n >> 12) & 0x3f])
    sb.write_char(base64_chars[(n >> 6) & 0x3f])
    sb.write_char(base64_chars[n & 0x3f])
    i = i + 3
  }
  let rem = len - i
  if rem == 1 {
    let n = data[i].to_int() << 16
    sb.write_char(base64_chars[(n >> 18) & 0x3f])
    sb.write_char(base64_chars[(n >> 12) & 0x3f])
    sb.write_char('=')
    sb.write_char('=')
  } else if rem == 2 {
    let n = (data[i].to_int() << 16) | (data[i + 1].to_int() << 8)
    sb.write_char(base64_chars[(n >> 18) & 0x3f])
    sb.write_char(base64_chars[(n >> 12) & 0x3f])
    sb.write_char(base64_chars[(n >> 6) & 0x3f])
    sb.write_char('=')
  }
  sb.to_string()
}

///|
/// Computes the standard RFC 4648 Base64-encoded HMAC-SHA256 of `data` under `key`.
pub fn hmac_sha256_base64(key : Bytes, data : Bytes) -> String {
  base64_encode(hmac_sha256(key, data))
}

///|
/// Compares two byte sequences in constant time without short-circuiting,
/// returning `1` when equal and `0` otherwise using branchless bitmasking.
fn constant_time_eq_bit(a : Bytes, b : Bytes) -> Int32 {
  let len_a = a.length()
  let len_b = b.length()
  let max_len = if len_a >= len_b { len_a } else { len_b }
  let mut diff = len_a ^ len_b
  for i = 0; i < max_len; i = i + 1 {
    let ba = if i < len_a { a[i].to_int() } else { 0 }
    let bb = if i < len_b { b[i].to_int() } else { 0 }
    diff = diff | (ba ^ bb)
  }
  ((diff | -diff).reinterpret_as_uint() >> 31).reinterpret_as_int() ^ 1
}

///|
/// Compares two byte sequences in constant time without short-circuiting.
pub fn constant_time_eq(a : Bytes, b : Bytes) -> Bool {
  constant_time_eq_bit(a, b) == 1
}

///|
/// Compares two strings directly over their UTF-16 code units in constant time
/// without short-circuiting (preserving distinct unpaired surrogate code units).
pub fn constant_time_eq_str(a : String, b : String) -> Bool {
  let len_a = a.length()
  let len_b = b.length()
  let max_len = if len_a >= len_b { len_a } else { len_b }
  let mut diff = len_a ^ len_b
  for i = 0; i < max_len; i = i + 1 {
    let ca = if i < len_a { a[i].to_int() } else { 0 }
    let cb = if i < len_b { b[i].to_int() } else { 0 }
    diff = diff | (ca ^ cb)
  }
  diff == 0
}

///|
/// Returns `true` if the MoonBit UTF-16 string contains any unpaired surrogate code unit.
pub fn has_unpaired_surrogate(s : String) -> Bool {
  let len = s.length()
  let mut i = 0
  while i < len {
    let cu = s[i].to_int()
    if cu >= 0xd800 && cu <= 0xdbff {
      if i + 1 >= len {
        return true
      }
      let next_cu = s[i + 1].to_int()
      if next_cu < 0xdc00 || next_cu > 0xdfff {
        return true
      }
      i = i + 2
    } else if cu >= 0xdc00 && cu <= 0xdfff {
      return true
    } else {
      i = i + 1
    }
  }
  false
}

///|
/// Returns `true` if `s` contains ASCII C0 controls, DEL (`0x7F`), C1 controls
/// (`U+0080..=U+009F`), or Unicode line/paragraph separators (`U+2028`, `U+2029`).
pub fn has_control_chars(s : String) -> Bool {
  let len = s.length()
  for i = 0; i < len; i = i + 1 {
    let cu = s[i].to_int()
    if cu < 0x20 ||
      cu == 0x7f ||
      (cu >= 0x80 && cu <= 0x9f) ||
      cu == 0x2028 ||
      cu == 0x2029 {
      return true
    }
  }
  false
}

///|
/// Converts ASCII uppercase letters (`A-Z`) to lowercase without altering non-ASCII code units.
pub fn ascii_to_lower(s : String) -> String {
  let len = s.length()
  let sb = StringBuilder::StringBuilder(capacity=len)
  for ch in s {
    let c = ch.to_int()
    if c >= 0x41 && c <= 0x5a {
      sb.write_char(Int32::unsafe_to_char(c + 32))
    } else {
      sb.write_char(ch)
    }
  }
  sb.to_string()
}

///|
/// Converts ASCII lowercase letters (`a-z`) to uppercase without altering non-ASCII code units.
pub fn ascii_to_upper(s : String) -> String {
  let len = s.length()
  let sb = StringBuilder::StringBuilder(capacity=len)
  for ch in s {
    let c = ch.to_int()
    if c >= 0x61 && c <= 0x7a {
      sb.write_char(Int32::unsafe_to_char(c - 32))
    } else {
      sb.write_char(ch)
    }
  }
  sb.to_string()
}

///|
/// Percent-encodes a UTF-8 string according to RFC 3986 unreserved characters (`A-Za-z0-9-._~`).
pub fn rfc3986_encode(input : String) -> String {
  let bytes = @utf8.encode(input)
  let sb = StringBuilder::StringBuilder(capacity=bytes.length())
  for i = 0; i < bytes.length(); i = i + 1 {
    let b = bytes[i].to_int()
    if is_rfc3986_unreserved(b) {
      sb.write_char(Int32::unsafe_to_char(b))
    } else {
      sb.write_char('%')
      sb.write_char(hex_upper_chars[(b >> 4) & 0x0f])
      sb.write_char(hex_upper_chars[b & 0x0f])
    }
  }
  sb.to_string()
}

///|
fn is_rfc3986_unreserved(b : Int32) -> Bool {
  (b >= 0x41 && b <= 0x5a) ||
  (b >= 0x61 && b <= 0x7a) ||
  (b >= 0x30 && b <= 0x39) ||
  b == 0x2d ||
  b == 0x2e ||
  b == 0x5f ||
  b == 0x7e
}

///|
fn hex_nibble(b : Int32) -> Int32? {
  if b >= 0x30 && b <= 0x39 {
    Some(b - 0x30)
  } else if b >= 0x61 && b <= 0x66 {
    Some(b - 0x61 + 10)
  } else if b >= 0x41 && b <= 0x46 {
    Some(b - 0x41 + 10)
  } else {
    None
  }
}

///|
fn parse_hex_u8(bytes : Array[Byte], idx : Int32) -> Int32? {
  if idx + 2 > bytes.length() {
    return None
  }
  match (hex_nibble(bytes[idx].to_int()), hex_nibble(bytes[idx + 1].to_int())) {
    (Some(hi), Some(lo)) => Some((hi << 4) | lo)
    _ => None
  }
}

///|
fn parse_hex_u16(bytes : Array[Byte], idx : Int32) -> Int32? {
  if idx + 4 > bytes.length() {
    return None
  }
  match
    (
      hex_nibble(bytes[idx].to_int()),
      hex_nibble(bytes[idx + 1].to_int()),
      hex_nibble(bytes[idx + 2].to_int()),
      hex_nibble(bytes[idx + 3].to_int()),
    ) {
    (Some(b0), Some(b1), Some(b2), Some(b3)) =>
      Some((b0 << 12) | (b1 << 8) | (b2 << 4) | b3)
    _ => None
  }
}

///|
fn parse_hex_u32(bytes : Array[Byte], idx : Int32) -> UInt32? {
  if idx + 8 > bytes.length() {
    return None
  }
  let mut val = 0U
  for offset = 0; offset < 8; offset = offset + 1 {
    match hex_nibble(bytes[idx + offset].to_int()) {
      Some(nib) => val = (val << 4) | nib.reinterpret_as_uint()
      None => return None
    }
  }
  Some(val)
}

///|
fn scalar_to_char(cp : Int32) -> Char? {
  if (cp >= 0 && cp <= 0xd7ff) || (cp >= 0xe000 && cp <= 0x10ffff) {
    Some(Int32::unsafe_to_char(cp))
  } else {
    None
  }
}

///|
fn parse_braced_unicode(
  bytes : Array[Byte],
  open_brace_idx : Int32,
) -> (Char, Int32)? {
  if open_brace_idx >= bytes.length() || bytes[open_brace_idx] != b'{' {
    return None
  }
  let mut val = 0
  let mut has_digit = false
  let mut idx = open_brace_idx + 1
  while idx < bytes.length() {
    let b = bytes[idx].to_int()
    if b == 0x7d {
      if !has_digit {
        return None
      }
      match scalar_to_char(val) {
        Some(ch) => return Some((ch, idx))
        None => return None
      }
    }
    match hex_nibble(b) {
      Some(nib) => {
        has_digit = true
        if !(val == 0 && nib == 0) {
          val = (val << 4) | nib
          if val > 0x10ffff {
            return None
          }
        }
        idx = idx + 1
      }
      None => return None
    }
  }
  None
}

///|
fn push_char_utf8_with_span(
  ch : Char,
  span_start : Int32,
  span_end : Int32,
  out_bytes : Array[Byte],
  out_starts : Array[Int32],
  out_ends : Array[Int32],
) -> Unit {
  let cp = ch.to_int()
  if cp < 0x80 {
    out_bytes.push(cp.to_byte())
    out_starts.push(span_start)
    out_ends.push(span_end)
  } else if cp < 0x800 {
    out_bytes.push((0xc0 | (cp >> 6)).to_byte())
    out_starts.push(span_start)
    out_ends.push(span_end)
    out_bytes.push((0x80 | (cp & 0x3f)).to_byte())
    out_starts.push(span_start)
    out_ends.push(span_end)
  } else if cp < 0x10000 {
    out_bytes.push((0xe0 | (cp >> 12)).to_byte())
    out_starts.push(span_start)
    out_ends.push(span_end)
    out_bytes.push((0x80 | ((cp >> 6) & 0x3f)).to_byte())
    out_starts.push(span_start)
    out_ends.push(span_end)
    out_bytes.push((0x80 | (cp & 0x3f)).to_byte())
    out_starts.push(span_start)
    out_ends.push(span_end)
  } else {
    out_bytes.push((0xf0 | (cp >> 18)).to_byte())
    out_starts.push(span_start)
    out_ends.push(span_end)
    out_bytes.push((0x80 | ((cp >> 12) & 0x3f)).to_byte())
    out_starts.push(span_start)
    out_ends.push(span_end)
    out_bytes.push((0x80 | ((cp >> 6) & 0x3f)).to_byte())
    out_starts.push(span_start)
    out_ends.push(span_end)
    out_bytes.push((0x80 | (cp & 0x3f)).to_byte())
    out_starts.push(span_start)
    out_ends.push(span_end)
  }
}

///|
priv struct SpanDecoded {
  bytes : Array[Byte]
  starts : Array[Int32]
  ends : Array[Int32]
}

///|
fn SpanDecoded::identity(raw : Bytes) -> SpanDecoded {
  let len = raw.length()
  let bytes : Array[Byte] = Array(capacity=len)
  let starts : Array[Int32] = Array(capacity=len)
  let ends : Array[Int32] = Array(capacity=len)
  for i = 0; i < len; i = i + 1 {
    bytes.push(raw[i])
    starts.push(i)
    ends.push(i + 1)
  }
  { bytes, starts, ends, }
}

///|
fn SpanDecoded::decode_one_pass(self : SpanDecoded) -> (SpanDecoded, Bool) {
  let src = self.bytes
  let len = src.length()
  let out_bytes : Array[Byte] = Array(capacity=len)
  let out_starts : Array[Int32] = Array(capacity=len)
  let out_ends : Array[Int32] = Array(capacity=len)
  let mut changed = false
  let mut i = 0
  let replacement = Int32::unsafe_to_char(0xfffd)
  while i < len {
    let b = src[i]
    if b == b'%' {
      match parse_hex_u8(src, i + 1) {
        Some(cp) => {
          out_bytes.push(cp.to_byte())
          out_starts.push(self.starts[i])
          out_ends.push(self.ends[i + 2])
          changed = true
          i = i + 3
        }
        None => {
          out_bytes.push(b)
          out_starts.push(self.starts[i])
          out_ends.push(self.ends[i])
          i = i + 1
        }
      }
    } else if b == b'\\' && i + 1 < len {
      let next_b = src[i + 1]
      if next_b == b'/' || next_b == b'"' || next_b == b'\\' {
        out_bytes.push(next_b)
        out_starts.push(self.starts[i])
        out_ends.push(self.ends[i + 1])
        changed = true
        i = i + 2
      } else if next_b == b'n' {
        out_bytes.push(b'\n')
        out_starts.push(self.starts[i])
        out_ends.push(self.ends[i + 1])
        changed = true
        i = i + 2
      } else if next_b == b'r' {
        out_bytes.push(b'\r')
        out_starts.push(self.starts[i])
        out_ends.push(self.ends[i + 1])
        changed = true
        i = i + 2
      } else if next_b == b't' {
        out_bytes.push(b'\t')
        out_starts.push(self.starts[i])
        out_ends.push(self.ends[i + 1])
        changed = true
        i = i + 2
      } else if next_b == b'b' {
        out_bytes.push(b'\x08')
        out_starts.push(self.starts[i])
        out_ends.push(self.ends[i + 1])
        changed = true
        i = i + 2
      } else if next_b == b'f' {
        out_bytes.push(b'\x0c')
        out_starts.push(self.starts[i])
        out_ends.push(self.ends[i + 1])
        changed = true
        i = i + 2
      } else if next_b == b'v' {
        out_bytes.push(b'\x0b')
        out_starts.push(self.starts[i])
        out_ends.push(self.ends[i + 1])
        changed = true
        i = i + 2
      } else if next_b == b'0' {
        out_bytes.push(b'\x00')
        out_starts.push(self.starts[i])
        out_ends.push(self.ends[i + 1])
        changed = true
        i = i + 2
      } else if next_b == b'x' {
        match parse_hex_u8(src, i + 2) {
          Some(cp) => {
            out_bytes.push(cp.to_byte())
            out_starts.push(self.starts[i])
            out_ends.push(self.ends[i + 3])
            changed = true
            i = i + 4
          }
          None => {
            out_bytes.push(b)
            out_starts.push(self.starts[i])
            out_ends.push(self.ends[i])
            i = i + 1
          }
        }
      } else if next_b == b'u' {
        match parse_braced_unicode(src, i + 2) {
          Some((ch, close_idx)) => {
            push_char_utf8_with_span(
              ch,
              self.starts[i],
              self.ends[close_idx],
              out_bytes,
              out_starts,
              out_ends,
            )
            changed = true
            i = close_idx + 1
          }
          None =>
            match parse_hex_u16(src, i + 2) {
              Some(cp) =>
                if cp >= 0xd800 && cp <= 0xdbff {
                  let mut handled_pair = false
                  if i + 11 < len && src[i + 6] == b'\\' && src[i + 7] == b'u' {
                    match parse_hex_u16(src, i + 8) {
                      Some(low) =>
                        if low >= 0xdc00 && low <= 0xdfff {
                          let scalar = 0x10000 +
                            (((cp - 0xd800) << 10) | (low - 0xdc00))
                          match scalar_to_char(scalar) {
                            Some(ch) => {
                              push_char_utf8_with_span(
                                ch,
                                self.starts[i],
                                self.ends[i + 11],
                                out_bytes,
                                out_starts,
                                out_ends,
                              )
                              changed = true
                              i = i + 12
                              handled_pair = true
                            }
                            None => ()
                          }
                        }
                      None => ()
                    }
                  }
                  if !handled_pair {
                    push_char_utf8_with_span(
                      replacement,
                      self.starts[i],
                      self.ends[i + 5],
                      out_bytes,
                      out_starts,
                      out_ends,
                    )
                    changed = true
                    i = i + 6
                  }
                } else if cp >= 0xdc00 && cp <= 0xdfff {
                  push_char_utf8_with_span(
                    replacement,
                    self.starts[i],
                    self.ends[i + 5],
                    out_bytes,
                    out_starts,
                    out_ends,
                  )
                  changed = true
                  i = i + 6
                } else {
                  match scalar_to_char(cp) {
                    Some(ch) => {
                      push_char_utf8_with_span(
                        ch,
                        self.starts[i],
                        self.ends[i + 5],
                        out_bytes,
                        out_starts,
                        out_ends,
                      )
                      changed = true
                      i = i + 6
                    }
                    None => {
                      out_bytes.push(b)
                      out_starts.push(self.starts[i])
                      out_ends.push(self.ends[i])
                      i = i + 1
                    }
                  }
                }
              None => {
                out_bytes.push(b)
                out_starts.push(self.starts[i])
                out_ends.push(self.ends[i])
                i = i + 1
              }
            }
        }
      } else if next_b == b'U' {
        match parse_hex_u32(src, i + 2) {
          Some(cp) => {
            let ch = if cp <= 0x10ffffU {
              match scalar_to_char(cp.reinterpret_as_int()) {
                Some(c) => c
                None => replacement
              }
            } else {
              replacement
            }
            push_char_utf8_with_span(
              ch,
              self.starts[i],
              self.ends[i + 9],
              out_bytes,
              out_starts,
              out_ends,
            )
            changed = true
            i = i + 10
          }
          None => {
            out_bytes.push(b)
            out_starts.push(self.starts[i])
            out_ends.push(self.ends[i])
            i = i + 1
          }
        }
      } else {
        out_bytes.push(b)
        out_starts.push(self.starts[i])
        out_ends.push(self.ends[i])
        i = i + 1
      }
    } else {
      out_bytes.push(b)
      out_starts.push(self.starts[i])
      out_ends.push(self.ends[i])
      i = i + 1
    }
  }
  ({ bytes: out_bytes, starts: out_starts, ends: out_ends, }, changed)
}
