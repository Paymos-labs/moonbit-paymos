///|
/// White-box boundary tests for signed 64-bit integer JSON parsing (`json_exact_int64`).

///|
test "wb: json_exact_int64 signed 64-bit min/max and overflow boundaries" {
  let max_val = @json.parse("9223372036854775807", preserve_number_repr=true)
  assert_eq(json_exact_int64(max_val), Some(9223372036854775807L))

  let min_val = @json.parse("-9223372036854775808", preserve_number_repr=true)
  assert_eq(json_exact_int64(min_val), Some(-9223372036854775808L))

  let pos_overflow = @json.parse(
    "9223372036854775808",
    preserve_number_repr=true,
  )
  assert_eq(json_exact_int64(pos_overflow), None)

  let neg_overflow = @json.parse(
    "-9223372036854775809",
    preserve_number_repr=true,
  )
  assert_eq(json_exact_int64(neg_overflow), None)

  let huge_pos = @json.parse("99999999999999999999", preserve_number_repr=true)
  assert_eq(json_exact_int64(huge_pos), None)

  let huge_neg = @json.parse("-99999999999999999999", preserve_number_repr=true)
  assert_eq(json_exact_int64(huge_neg), None)

  let zero_val = @json.parse("0", preserve_number_repr=true)
  assert_eq(json_exact_int64(zero_val), Some(0L))

  let float_val = @json.parse("1700000000.5", preserve_number_repr=true)
  assert_eq(json_exact_int64(float_val), None)

  let exp_val = @json.parse("1e10", preserve_number_repr=true)
  assert_eq(json_exact_int64(exp_val), None)

  // Repr-less Double fallback bounds:
  // 2^63 (9223372036854775808.0) is strictly out of signed Int64 range.
  assert_eq(json_exact_int64(Json::number(9223372036854775808.0)), None)
  // -2^63 (-9223372036854775808.0) is exact Int64::min_value.
  assert_eq(
    json_exact_int64(Json::number(-9223372036854775808.0)),
    Some(-9223372036854775808L),
  )
  // Below -2^63 must return None without UB/wraparound.
  assert_eq(json_exact_int64(Json::number(-9223372036854777856.0)), None)
  assert_eq(json_exact_int64(Json::number(1.0e20)), None)
  assert_eq(json_exact_int64(Json::number(1700000000.0)), Some(1700000000L))
  assert_eq(json_exact_int64(Json::number(1700000000.25)), None)
}
