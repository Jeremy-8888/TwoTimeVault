#!/usr/bin/env python3
"""
Solver for SecureVault v2 -- the AES-GCM nonce-reuse ("Forbidden Attack").

Background
----------
The service encrypts every single-block (16 byte), zero-AAD note with
AES-GCM under the SAME (key, nonce) pair. That one bug is enough to forge
a valid ciphertext+tag for a message we *choose* -- e.g. the admin note --
without ever learning the AES key.

For a single 16-byte plaintext block P encrypted with no AAD:

    C  = P XOR KS1                          (KS1 = E_K(inc32(Y0)), the first
                                              keystream block)
    GHASH(H, C) = C*H^2 XOR L*H             (L = length block; constant here
                                              since every message is exactly
                                              one 16-byte block with no AAD)
    Tag = MSB128( GHASH(H, C) XOR S )       (S = E_K(Y0), the tag mask)

Because L and S never change (fixed nonce => fixed Y0), if we capture two
notes with plaintexts Pa, Pb we get:

    Tag_a XOR Tag_b = (Ca XOR Cb) * H^2

Squaring is the Frobenius map x -> x^2 on GF(2^128), which is a field
automorphism (so it's multiplicative: sqrt(u*v) = sqrt(u)*sqrt(v)) and a
bijection with inverse sqrt(x) = x^(2^127). Solving for H^2 first:

    H^2 = (Tag_a XOR Tag_b) * (Ca XOR Cb)^-1
    H   = sqrt( (Tag_a XOR Tag_b) * (Ca XOR Cb)^-1 )

Once H is known, S falls out of either equation, and KS1 falls out of
Ca XOR Pa (both of which we chose, so we know them). With H, S and KS1 in
hand we can encrypt+authenticate ANY message we like -- including the
admin note -- entirely without the key.
"""
import socket
import binascii
import sys

# ---------------------------------------------------------------------------
# GF(2^128) arithmetic, exactly as defined by NIST SP 800-38D / the GCM spec.
# A 128-bit block is treated as an integer where bit 127 is the block's
# first (leftmost / most-significant) bit -- i.e. int.from_bytes(block,"big").
# ---------------------------------------------------------------------------
R = 0xE1000000000000000000000000000000  # x^128 + x^7 + x^2 + x + 1, reflected form
MASK128 = (1 << 128) - 1
IDENTITY = 1 << 127  # the multiplicative identity in GCM's bit-reflected
                     # representation is 0x80000...0, NOT plain integer 1


def gf_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ R
        else:
            v = v >> 1
    return z & MASK128


def gf_pow(x: int, e: int) -> int:
    result = IDENTITY
    base = x
    while e:
        if e & 1:
            result = gf_mul(result, base)
        base = gf_mul(base, base)
        e >>= 1
    return result


def gf_inv(x: int) -> int:
    # GF(2^128)* has order 2^128 - 1; x^(2^128 - 2) = x^-1
    return gf_pow(x, (1 << 128) - 2)


def gf_sqrt(x: int) -> int:
    # squaring is the Frobenius automorphism (order 128) on GF(2^128);
    # its inverse is raising to the 2^127 power.
    return gf_pow(x, 1 << 127)


def to_int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def to_bytes(i: int) -> bytes:
    return (i & MASK128).to_bytes(16, "big")


def ghash_len_block(aad_bits: int, ct_bits: int) -> int:
    return (aad_bits << 64) | ct_bits


# with 0 AAD bytes and exactly 16 ciphertext bytes (128 bits):
L_BLOCK = ghash_len_block(0, 128)


def ghash_single_block(c_int: int, h: int) -> int:
    # X1 = (0 XOR C) * H
    x1 = gf_mul(c_int, h)
    # X2 = (X1 XOR L) * H
    x2 = gf_mul(x1 ^ L_BLOCK, h)
    return x2


# ---------------------------------------------------------------------------
# Network plumbing
# ---------------------------------------------------------------------------
class Conn:
    def __init__(self, host, port):
        self.s = socket.create_connection((host, port))
        self.f = self.s.makefile("rb")

    def readline(self) -> bytes:
        return self.f.readline()

    def read_until_prompt(self):
        # drain lines until we see the "> " prompt
        lines = []
        while True:
            line = self.readline()
            if not line:
                raise EOFError
            lines.append(line)
            if line.strip() == b">":
                break
        return lines

    def sendline(self, data: bytes):
        self.s.sendall(data + b"\n")


def store_note(conn: Conn, plaintext: bytes):
    conn.read_until_prompt()
    conn.sendline(b"1")
    conn.readline()  # "Enter note as hex..."
    conn.sendline(binascii.hexlify(plaintext))
    ct_line = conn.readline()
    tag_line = conn.readline()
    ct = binascii.unhexlify(ct_line.split(b":")[1].strip())
    tag = binascii.unhexlify(tag_line.split(b":")[1].strip())
    return ct, tag


def unlock_vault(conn: Conn, ciphertext: bytes, tag: bytes):
    conn.read_until_prompt()
    conn.sendline(b"2")
    conn.readline()  # "Enter ciphertext as hex..."
    conn.sendline(binascii.hexlify(ciphertext))
    conn.readline()  # "Enter tag as hex..."
    conn.sendline(binascii.hexlify(tag))
    resp1 = conn.readline()
    resp2 = b""
    if resp1.startswith(b"[+]"):
        resp2 = conn.readline()
    return resp1, resp2


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 5000

    conn = Conn(host, port)

    # Two arbitrary, distinct 16-byte plaintexts, chosen by us.
    Pa = b"AAAAAAAAAAAAAAAA"
    Pb = b"BBBBBBBBBBBBBBBB"

    Ca, Ta = store_note(conn, Pa)
    Cb, Tb = store_note(conn, Pb)
    print(f"[*] Captured pair A: C={Ca.hex()} T={Ta.hex()}")
    print(f"[*] Captured pair B: C={Cb.hex()} T={Tb.hex()}")

    ca, cb = to_int(Ca), to_int(Cb)
    ta, tb = to_int(Ta), to_int(Tb)

    # H = sqrt( (Ta XOR Tb) * (Ca XOR Cb)^-1 )
    diff_c = ca ^ cb
    diff_t = ta ^ tb
    h = gf_sqrt(gf_mul(diff_t, gf_inv(diff_c)))
    print(f"[+] Recovered GHASH subkey H = {to_bytes(h).hex()}")

    # Recover the tag mask S from pair A, sanity-check against pair B.
    s = ghash_single_block(ca, h) ^ ta
    predicted_tb = ghash_single_block(cb, h) ^ s
    assert predicted_tb == tb, "consistency check failed -- H/S recovery is wrong"
    print(f"[+] Recovered tag mask S = {to_bytes(s).hex()}  (consistency check passed)")

    # Recover the data keystream block: we know Pa and Ca, so
    # KS1 = Ca XOR Pa (valid for every message since nonce is reused).
    ks1 = to_int(Ca) ^ to_int(Pa)
    print(f"[+] Recovered keystream block KS1 = {to_bytes(ks1).hex()}")

    # Forge ciphertext + tag for the admin note, without ever touching K.
    magic = b"ADMIN:GIVEFLAG!!"
    c_forged_int = to_int(magic) ^ ks1
    tag_forged_int = ghash_single_block(c_forged_int, h) ^ s

    c_forged = to_bytes(c_forged_int)
    tag_forged = to_bytes(tag_forged_int)
    print(f"[+] Forged ciphertext = {c_forged.hex()}")
    print(f"[+] Forged tag        = {tag_forged.hex()}")

    resp1, resp2 = unlock_vault(conn, c_forged, tag_forged)
    print("[*] Server says:", resp1.decode(errors="replace").strip())
    if resp2:
        print("[*]            ", resp2.decode(errors="replace").strip())


if __name__ == "__main__":
    main()
