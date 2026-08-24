#!/usr/bin/env python3
"""
SecureVault v2 -- an "encrypted notes" service.

Flavor text (see writeup / handout for the player-facing version):
    The devs hot-fixed a crash last sprint by pinning the AES-GCM nonce to a
    constant while they "investigated properly". They never got round to
    reverting it before deploying. Surely a 96-bit nonce reused across every
    single message can't matter that much... right?

This file is the actual TCP service players connect to with `nc`.
"""
import os
import socketserver
import socket
import binascii
import sys

from Crypto.Cipher import AES

# ---------------------------------------------------------------------------
# "Secret" server state
# ---------------------------------------------------------------------------
KEY = os.urandom(16)                 # AES-128 key, never revealed
NONCE = bytes.fromhex("00" * 11 + "01")  # THE BUG: fixed 12-byte nonce, reused
                                          # for every single message, forever.

FLAG = os.environ.get("FLAG", "flag{test_flag_replace_me}").encode()

MAGIC_PLAINTEXT = b"ADMIN:GIVEFLAG!!"   # exactly 16 bytes -- the "admin note"
assert len(MAGIC_PLAINTEXT) == 16

BANNER = r"""
=====================================================
   SecureVault v2 -- encrypted note storage service
=====================================================
Store a note and we'll hand you back the AES-GCM
ciphertext + tag. Only a note that decrypts+verifies
to a valid ADMIN note will unlock the vault flag.

  1) Store a note (encrypt)
  2) Unlock vault (submit ciphertext+tag)
  3) Quit
"""

MAX_QUERIES = 8


def gcm_encrypt(plaintext: bytes):
    cipher = AES.new(KEY, AES.MODE_GCM, nonce=NONCE)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return ct, tag


def gcm_verify(ciphertext: bytes, tag: bytes):
    cipher = AES.new(KEY, AES.MODE_GCM, nonce=NONCE)
    try:
        pt = cipher.decrypt_and_verify(ciphertext, tag)
        return pt
    except (ValueError, KeyError):
        return None


class Handler(socketserver.StreamRequestHandler):
    def sendline(self, s: bytes):
        self.wfile.write(s + b"\n")

    def readline(self) -> bytes:
        line = self.rfile.readline()
        if not line:
            raise ConnectionError("client disconnected")
        return line.strip()

    def handle(self):
        self.sendline(BANNER.encode())
        queries = 0
        try:
            while True:
                self.sendline(b"> ")
                choice = self.readline()

                if choice == b"1":
                    if queries >= MAX_QUERIES:
                        self.sendline(b"[!] Note quota exceeded for this connection.")
                        continue
                    self.sendline(b"Enter note as hex (exactly 16 bytes / 32 hex chars): ")
                    hexpt = self.readline()
                    try:
                        pt = binascii.unhexlify(hexpt)
                    except binascii.Error:
                        self.sendline(b"[!] Bad hex.")
                        continue
                    if len(pt) != 16:
                        self.sendline(b"[!] Note must be exactly 16 bytes.")
                        continue
                    if pt == MAGIC_PLAINTEXT:
                        self.sendline(b"[!] Nice try. That note is reserved.")
                        continue
                    queries += 1
                    ct, tag = gcm_encrypt(pt)
                    self.sendline(b"ciphertext: " + binascii.hexlify(ct))
                    self.sendline(b"tag       : " + binascii.hexlify(tag))

                elif choice == b"2":
                    self.sendline(b"Enter ciphertext as hex (16 bytes): ")
                    hexct = self.readline()
                    self.sendline(b"Enter tag as hex (16 bytes): ")
                    hextag = self.readline()
                    try:
                        ct = binascii.unhexlify(hexct)
                        tag = binascii.unhexlify(hextag)
                    except binascii.Error:
                        self.sendline(b"[!] Bad hex.")
                        continue
                    if len(ct) != 16 or len(tag) != 16:
                        self.sendline(b"[!] Ciphertext and tag must each be 16 bytes.")
                        continue
                    pt = gcm_verify(ct, tag)
                    if pt is None:
                        self.sendline(b"[!] Forgery detected / bad tag. Access denied.")
                        continue
                    if pt == MAGIC_PLAINTEXT:
                        self.sendline(b"[+] Welcome, admin. Here is your flag:")
                        self.sendline(FLAG)
                    else:
                        self.sendline(b"[!] Valid note, but not an admin note. Access denied.")

                elif choice == b"3":
                    self.sendline(b"bye")
                    return
                else:
                    self.sendline(b"[!] Invalid choice.")
        except (ConnectionError, BrokenPipeError):
            return


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    with ThreadingTCPServer(("0.0.0.0", port), Handler) as server:
        print(f"[*] SecureVault listening on 0.0.0.0:{port}")
        server.serve_forever()


if __name__ == "__main__":
    main()
