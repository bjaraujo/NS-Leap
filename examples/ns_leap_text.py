"""Encrypt and decrypt your own text with NS-Leap.

Run from the project root:

    python examples/ns_leap_text.py encrypt "Meet me at the pond at noon."
    python examples/ns_leap_text.py encrypt "Meet me at the pond at noon." --label "to: Bob"
    python examples/ns_leap_text.py decrypt KEY NONCE SEALED [--label "to: Bob"]

encrypt makes a fresh random key and nonce and prints all three hex strings;
pass them to decrypt to get the text back. Change one character of SEALED,
the label or the key and decryption is refused.
Research prototype: unanalysed, not for real secrets.
"""

import argparse
import os
import secrets
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from nsleap import leapfrog as lf  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="Encrypt or decrypt text with NS-Leap.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("encrypt", help="encrypt a text with a fresh random key")
    e.add_argument("text")
    e.add_argument("--label", default="", help="sent in the clear but protected by the tag")
    d = sub.add_parser("decrypt", help="decrypt with the key and nonce printed by encrypt")
    d.add_argument("key")
    d.add_argument("nonce")
    d.add_argument("sealed")
    d.add_argument("--label", default="")
    a = ap.parse_args()

    if a.cmd == "encrypt":
        key, nonce = secrets.token_bytes(32), secrets.token_bytes(16)
        sealed = lf.encrypt(key, nonce, a.text.encode(), a.label.encode())
        print(f"key    {key.hex()}")
        print(f"nonce  {nonce.hex()}")
        print(f"sealed {sealed.hex()}")
        print(f"       ({len(sealed) - 16} ciphertext bytes + 16-byte tag)")
        print("\nTo decrypt:")
        label = f' --label "{a.label}"' if a.label else ""
        print(f"python examples/ns_leap_text.py decrypt {key.hex()} {nonce.hex()} {sealed.hex()}{label}")
    else:
        try:
            text = lf.decrypt(bytes.fromhex(a.key), bytes.fromhex(a.nonce),
                              bytes.fromhex(a.sealed), a.label.encode())
        except ValueError as err:
            sys.exit(f"rejected: {err}")
        print(text.decode(errors="replace"))


if __name__ == "__main__":
    main()
