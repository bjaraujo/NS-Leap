"""NS-Leap: encrypt, decrypt, catch tampering, and watch the rounds mix.

Run from the project root:  python examples/leapfrog_demo.py
Research prototype: unanalysed, not for real data.
"""

import os
import random
import secrets
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from nsleap import leapfrog as lf  # noqa: E402

key, nonce = secrets.token_bytes(32), secrets.token_bytes(16)
msg = b"hello NS-Leap"

sealed = lf.encrypt(key, nonce, msg, ad=b"demo")
print(f"message    : {msg!r}")
print(f"sealed     : {sealed.hex()}  ({len(msg)} bytes + 16-byte tag)")
print(f"decrypted  : {lf.decrypt(key, nonce, sealed, ad=b'demo')!r}")

bad = bytearray(sealed)
bad[0] ^= 1
try:
    lf.decrypt(key, nonce, bytes(bad), ad=b"demo")
except ValueError as e:
    print(f"one bit flipped -> {e}")

print("\nHow fast the flow mixes: flip one input bit, count output bits that change (ideal 256 of 512)")
rng = random.Random(1)
x = [rng.getrandbits(32) for _ in range(16)]
y = x[:]
y[0] ^= 1
for r in (1, 2, 3, 4, 5, 8, lf.ROUNDS):
    d = sum(bin(a ^ b).count("1") for a, b in zip(lf.permute(x, r), lf.permute(y, r)))
    print(f"  {r:>2} rounds: {d:>3} bits  {'#' * (d // 8)}")
