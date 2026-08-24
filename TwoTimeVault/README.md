# TwoTimeVault

**Category:** Crypto
**Difficulty:** Hard
**Author:** Jeremy Lai

A CTF challenge built around the AES-GCM "Forbidden Attack" (Joux, 2006) --
nonce reuse in AES-GCM lets an attacker recover the GHASH authentication
key and forge valid ciphertext/tag pairs for arbitrary messages, without
ever learning the AES key itself.

## What this is

`dist/server.py` is an "encrypted notes" service. It encrypts every note
with AES-128-GCM under a hardcoded, reused nonce -- a bug, left in from a
hot-fix that never got reverted. That single bug is enough to forge a
valid ciphertext + tag for an admin note and unlock the flag, entirely
without the key.

`sol/solve.py` is the working exploit: it connects to the running
server, captures two ciphertext/tag pairs, recovers the authentication
key via GF(2^128) field arithmetic, forges the admin note, and prints
the flag.

`sol/writeup.md` has the full mathematical derivation and walkthrough.

## How to run it locally

Requires Python 3 and `pycryptodome`.

```bash
pip install pycryptodome
```

**Terminal 1 -- start the server** (leave this running):
```bash
cd dist
python3 server.py 5000
```
It should print:
```
[*] SecureVault listening on 0.0.0.0:5000
```

To use the real flag instead of the placeholder, set it before starting
the server:
```bash
# PowerShell
$env:FLAG = "NYP{n0nc3_reuse_1s_th3_f0rb1dd3n_att4ck}"
python3 server.py 5000

# bash / zsh
FLAG='NYP{n0nc3_reuse_1s_th3_f0rb1dd3n_att4ck}' python3 server.py 5000
```

**Terminal 2 -- run the solver** (separate terminal, server must still
be running):
```bash
cd sol
python3 solve.py 127.0.0.1 5000
```

## What success looks like

`solve.py` should print something like this, ending with the flag:

```
[*] Captured pair A: C=... T=...
[*] Captured pair B: C=... T=...
[+] Recovered GHASH subkey H = ...
[+] Recovered tag mask S = ...  (consistency check passed)
[+] Recovered keystream block KS1 = ...
[+] Forged ciphertext = ...
[+] Forged tag        = ...
[*] Server says: [+] Welcome, admin. Here is your flag:
[*]              NYP{n0nc3_reuse_1s_th3_f0rb1dd3n_att4ck}
```

If the final line shows the flag you set via the `FLAG` environment
variable, the challenge works correctly end to end.

## Deploying

`Dockerfile` builds the service into a container:
```bash
docker build -t twotimevault .
docker run -d -e FLAG='NYP{...}' -p 5000:5000 twotimevault
```
Set `FLAG` to the real competition flag -- the Dockerfile's default is
only a placeholder.

## Files

```
dist/
  server.py      -- the challenge service (given to players)
  Hints.txt       -- tiered hint file (given to players)
sol/
  solve.py       -- working exploit / proof the challenge is solvable
  writeup.md     -- full solution writeup
challenge.yml    -- CTFd/ctfcli challenge metadata
Dockerfile       -- builds the service for deployment
```
