# Fixed-point arithmetic in `pqcore-fndsa`

This note records every scaling decision in the integer-only FN-DSA core and
the error bounds that justify them. It is a design record, not a validation or
side-channel claim.

## Representation

`Fp = i128` stores `value * 2^64`:

| Property | Value |
| --- | --- |
| Fractional bits | 64 |
| Resolution | `2^-64` |
| Range | `[-2^63, 2^63)` |
| Rounding (multiply, divide) | nearest, ties to even |
| Rounding (square root) | floor of the exact root |
| Saturation | on overflow; unreachable for the analysed ranges |

A value `x` stored as `r` satisfies `|r/2^64 - x| <= 2^-65` after one rounded
operation.

## Operation error

Let `u = 2^-64`.

| Operation | Implementation | Error |
| --- | --- | --- |
| add, sub | exact two's-complement addition | no new error; inputs add |
| mul | exact 256-bit product, one round-to-nearest | `<= 1/2 ulp` |
| div | exact 192-bit dividend, exact quotient and remainder, one round | `<= 1/2 ulp` |
| sqrt | digit-by-digit integer square root of `r << 64` | `<= 1 ulp` |
| rint, floor, trunc | integer shifts and masks | exact |
| expm_p63 | integer FACCT polynomial, 64-bit high products | same inputs give same bits |

## FFT error bound

One FFT layer applies `n/2` butterflies. Each butterfly is one complex
product (four fixed-point products and two additions) plus two complex
additions. If `M` is the largest absolute FFT coefficient entering a layer,
the layer output is bounded by `M * (1 + 2 + 2^-64)` in magnitude, and the
rounding error of each product is at most `1/2 ulp` of the product magnitude.

Over `L = log2(n)` layers:

```
|error| <= (number of products) * 1/2 * 2^-64 * max|coefficient|
        <= 4 * L * n * M * 2^-65
```

For `n = 1024`, `L = 10`, and the signing path where FFT coefficients stay
below `2^40` (the Gram matrix of a Falcon key is bounded by
`n * 127^2 * 2 < 2^25` and the LDL quotients by the `q`-scaled basis), the
absolute error is below `2^19 * 2^40 * 2^-65 = 2^-6`, which is many orders of
magnitude below the `1/2` rounding margin of a sampler decision. This is why
every Falcon KAT signature is reproduced bit-for-bit by the fixed-point
implementation (see `tests/kat.rs`).

In verification no fixed point is used at all: the NTT over `q = 12289` is
exact integer arithmetic, and the final norm comparison is exact.

## Scaling decisions

### Signing

* Key and target polynomials are converted with `fpr_of` semantics: an `i8`
  coefficient maps to `fp_of(i64)` exactly.
* FFT and inverse FFT keep the `2^64` scale; the inverse transform's `2/N`
  factor is the precomputed `P2_TAB[logn]`, itself rounded once from the
  binary64 reference constant.
* Twiddle factors are the Falcon `fpr_gm_tab` binary64 constants rounded once
  to `2^-64`. They are generated into `src/tables.rs`.
* The sampler's center `mu` and inverse sigma `1/sigma` are fixed-point values.
  `floor(mu)` is exact, and the fractional part is exact up to one ulp.
* `BerExp` reduces `x = s*log(2) + r`, truncates `x * 2^63` with one shift, and
  evaluates the integer FACCT polynomial. The comparison against the PRNG is a
  64-bit integer comparison, so the fixed-point error only matters through the
  low bits of the threshold; a one-unit difference flips a decision with
  probability about `2^-56`.

### Key generation

Key generation contains the NTRU solver, whose intermediate coefficients reach
thousands of bits. Binary64 handles that with its exponent range; plain fixed
point cannot. The solver therefore uses [`SoftF64`], an integer-only binary64
emulation (64-bit significand plus explicit binary exponent) with the same
round-to-nearest-even behaviour as the reference. Every soft-float operation,
the FFT and the LDL decomposition were differentially checked against the
C reference bit-for-bit, and the big-integer/RNS/CRT layers were checked on
random inputs.

Two length errors were the remaining cause of divergence: the reference
distinguishes the number of significant words (`FGlen`) from the coefficient
stride (`llen`) when subtracting the scaled reduction polynomial, and the
same distinction applies to the `zint_sub_scaled` destination. Passing the
whole buffer instead of exactly `FGlen` words corrupted the sign-extension
words of neighbouring coefficients. With the lengths separated, the NTRU
chain matches the reference at every depth and both key-generation KAT files
pass byte-for-byte.

[`SoftF64`]: crate::softfloat::SoftF64

## Constant-time properties

The fixed-point primitives used by the NTT/FFT kernels are written as mask
selections, not conditionals: `fp_add`, `fp_sub`, `fp_neg` and `fp_mul` compute
an overflow mask arithmetically and blend the saturated value with bitwise
operations. The blend mask is passed through `pqcore_ct::optimization_barrier`
because LLVM otherwise reconstitutes a conditional branch from the select
pattern in optimized builds (observed by ctgrind in release, fixed here).
`fp_half` is a shift and the FFT's twiddle indices are loop-derived, never
data-derived.

`fp_div` is **not** branchless: its bit-by-bit division performs a conditional
subtract per round. It is used only inside signing's LDL tree, which is
intentionally variable-time (rejection sampling), and is recorded as such in
the variable-time report rather than claimed constant time.

## Overflow analysis

* Signing: the largest intermediate is a product of two FFT coefficients of
  the `q`-scaled Gram matrix, bounded by `2^25 * 2^25 = 2^50` in value, i.e.
  `2^114` as a raw fixed-point integer, below `2^127`.
* Sampler: `(z-r)^2 / (2 sigma^2)` stays below `2^20` in value; the exponential
  argument is below `2^11` after reduction.
* Key generation: normalization keeps every FFT operand below `2^21` in
  value; the largest product is below `2^44`, i.e. `2^108` raw.

Saturation is implemented so that malformed input can never wrap into an
accepted value; all reachable ranges above are far from it.
