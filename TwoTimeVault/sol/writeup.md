# WRITEUP: SecureVault v2 (AES-GCM Nonce Reuse / Forbidden Attack)

## 1. Recon

Connecting to the service, we get a menu:

```
1) Store a note (encrypt)
2) Unlock vault (submit ciphertext+tag)
3) Quit
```

Option 1 lets us submit any 16-byte (exactly one AES block) plaintext as
hex and get back an AES-GCM ciphertext + 16-byte tag. Option 2 lets us
submit an arbitrary ciphertext + tag; if it decrypts and *authenticates*
to the fixed admin string `ADMIN:GIVEFLAG!!` (16 bytes), we get the flag.
Asking the encrypt oracle for that exact plaintext is blocked, so we
can't just request it directly -- we have to forge it ourselves.

The challenge name and flavor text ("the nonce got hardcoded during a
hot-fix") is the tell: this is a **nonce-reuse attack on AES-GCM**.

## 2. Background: how AES-GCM actually works

For a message with no associated data (AAD) and ciphertext blocks
`C1, C2, ..., Cn`, encrypted under key `K` and nonce `N`:

- `H = E_K(0^128)` -- the GHASH subkey, derived once from the key.
- `Y0 = N || 0x00000001` (for a 96-bit nonce) -- the initial counter block.
- Data is encrypted in CTR mode starting at counter `Y0 + 1`:
  `Ci = Pi XOR E_K(Y0 + i)`.
- The authentication tag is computed via GHASH, a polynomial evaluation
  in `GF(2^128)`:

  ```
  X0 = 0
  Xi = (X_{i-1} XOR Ci) * H          for each ciphertext block
  X_{n+1} = (Xn XOR L) * H           L = 64-bit(|AAD| bits) || 64-bit(|C| bits)
  GHASH = X_{n+1}
  Tag = MSB128( GHASH XOR E_K(Y0) )
  ```

  All arithmetic is in `GF(2^128)` with the reduction polynomial
  `x^128 + x^7 + x^2 + x + 1`, using GCM's specific bit-reflected encoding
  (a 16-byte block `b` is treated as the integer
  `int.from_bytes(b, "big")`, where the **most significant bit of that
  integer is the field element's `x^0` coefficient** -- this matters
  later, see "gotcha" below).

The critical design assumption GCM makes is: **the nonce is never reused
under the same key.** If it is, `H` and `E_K(Y0)` (call it `S`) are
identical across every message encrypted with that (key, nonce) pair --
and that's exactly the flaw this service has.

## 3. Specializing GHASH to our case

Our service always encrypts exactly one 16-byte plaintext block with no
AAD. That simplifies GHASH a lot. With `n=1` ciphertext block `C` and
`AAD` length 0:

```
X1 = (0 XOR C) * H = C*H
X2 = (X1 XOR L) * H = (C*H XOR L) * H = C*H^2 XOR L*H
GHASH(C) = C*H^2 XOR L*H
```

`L` is the length block: 0 bits of AAD, 128 bits of ciphertext, so
`L = 0x00000000000000000000000000000080` -- and crucially, **`L` is the
same constant for every message**, because every message is exactly one
16-byte block with no AAD.

So for a plaintext block `P` with ciphertext `C = P XOR KS1` (`KS1` being
the reused first keystream block `E_K(Y0+1)`):

```
Tag = MSB128( C*H^2 XOR L*H XOR S )        where S = E_K(Y0)
```

Since the nonce never changes, `H`, `L`, `S`, and `KS1` are **all
constant across every note we store**.

## 4. Recovering H (the Forbidden Attack step)

Request two notes with distinct chosen plaintexts `Pa`, `Pb`, getting
back `(Ca, Ta)` and `(Cb, Tb)`.

```
Ta = Ca*H^2 XOR L*H XOR S
Tb = Cb*H^2 XOR L*H XOR S
```

XOR them together -- the `L*H` and `S` terms, being identical in both,
cancel completely:

```
Ta XOR Tb = (Ca XOR Cb) * H^2
```

Let `d = Ca XOR Cb` (known) and `t = Ta XOR Tb` (known). Then:

```
H^2 = t * d^-1
H   = sqrt(t * d^-1)
```

**Square roots in `GF(2^n)` for `n` a power of characteristic 2 always
exist and are unique**, because squaring (`x -> x^2`) is the Frobenius
map, a field automorphism -- a bijection on the field. Its inverse is
another power of itself: since `x^(2^128) = x` for every element of
`GF(2^128)` (every element satisfies this because the multiplicative
group has order `2^128 - 1`), we get

```
sqrt(x) = x^(2^127)
```

because squaring `x^(2^127)` gives `x^(2^128) = x`.

So with only two ciphertext/tag pairs and no knowledge of the key
whatsoever, we can compute:

```
H = ( (Ta XOR Tb) * (Ca XOR Cb)^-1 ) ^ (2^127)
```

This is the essence of Joux's 2006 "Forbidden Attack" on GCM: nonce
reuse leaks the authentication subkey via a simple algebraic relation,
because GHASH is just a polynomial evaluation and polynomial evaluations
at a *reused point* `H` are linear in the message once you look at
differences.

## 5. Recovering S and the keystream

Once `H` is known, `S` falls right out of either tag equation:

```
S = Ta XOR Ca*H^2 XOR L*H
```

And since *we chose* the plaintexts `Pa`, we trivially know the
keystream block used for data encryption:

```
KS1 = Ca XOR Pa
```

(this also happens to be a "two-time pad" break of confidentiality --
nonce reuse breaks GCM's secrecy independently of the MAC forgery).

## 6. Forging the admin note

We now hold `H`, `S`, `L`, and `KS1` -- everything needed to encrypt and
authenticate an arbitrary 16-byte message `M`, with **no knowledge of the
AES key at all**:

```
C_forged   = M XOR KS1
Tag_forged = MSB128( C_forged*H^2 XOR L*H XOR S )
```

Set `M = "ADMIN:GIVEFLAG!!"`, submit `(C_forged, Tag_forged)` to the
"unlock vault" oracle, and it decrypts to exactly the admin string and
verifies -- the server can't distinguish our forgery from a real
encryption, because we've reconstructed every quantity the real
encryption process would have used.

## 7. Implementation gotcha: GCM's field representation

If you implement `GF(2^128)` arithmetic yourself (rather than using a
library like SageMath), the easy mistake is assuming the integer `1`
is the field's multiplicative identity. It isn't, under GCM's
bit-reflected convention: a 16-byte block `b0 b1 ... b127` represents the
polynomial `b0 + b1*x + b2*x^2 + ... + b127*x^127`, so the identity
element (`1`, i.e. `b0=1`, all else 0) is the *first* bit of the block --
which, when the block is read as a big-endian integer, is the **most
significant bit**: `0x80000000000000000000000000000000`
(`1 << 127`), not `0x00...01`.

If your modular-exponentiation routine (used for both the field inverse
`x^(2^128-2)` and the square root `x^(2^127)`) seeds its accumulator with
plain integer `1` instead of `1 << 127`, every exponentiation silently
returns a wrong (but plausible-looking) answer, and `H` recovery fails
in a way that's easy to misdiagnose as a GHASH-formula bug rather than
an identity-element bug. Always sanity-check primitives in isolation:
confirm `gf_mul(x, gf_inv(x)) == IDENTITY` and `gf_mul(sqrt(x), sqrt(x))
== x` for random `x` before trusting a larger derivation built on top of
them.

## 8. Full solve script

See `solution/solve.py`. Running it against the live service:

```
$ python3 solution/solve.py <host> <port>
[*] Captured pair A: C=... T=...
[*] Captured pair B: C=... T=...
[+] Recovered GHASH subkey H = ...
[+] Recovered tag mask S = ...  (consistency check passed)
[+] Recovered keystream block KS1 = ...
[+] Forged ciphertext = ...
[+] Forged tag        = ...
[*] Server says: [+] Welcome, admin. Here is your flag:
[*]              flag{...}
```

## 9. Extensions (for a harder variant)

This challenge constrains every message to exactly one plaintext block
with zero AAD specifically so the GHASH relation reduces to a solvable
quadratic (`H^2 = known value`). The general Forbidden Attack, for
multi-block messages, produces a higher-degree polynomial in `H`:

```
sum_i (Ca_i XOR Cb_i) * H^(n+2-i) = 0
```

whose roots (candidates for `H`) must be found via polynomial
factorization over `GF(2^128)` (e.g. Berlekamp / equal-degree
factorization, or simply `PolynomialRing(GF(2^128), 'x')(coeffs).roots()`
in SageMath), followed by testing each candidate root against a third
known ciphertext/tag pair to identify the true `H` among the (usually
several) roots. That is a natural way to raise this challenge's
difficulty further without changing its core idea.

## Key takeaway

**Never reuse a nonce with AES-GCM.** A single repeated (key, nonce)
pair is enough to leak the authentication key and forge arbitrary valid
ciphertexts, independent of AES's own security -- the break lives
entirely in GCM's mode-of-operation math, not in the block cipher.
