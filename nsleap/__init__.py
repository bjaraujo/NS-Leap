"""NS-Leap: authenticated encryption from Leapfrog-512, a reversible
kick-drift-kick permutation.

Research prototype: unanalysed beyond the author's own attacks, not
constant-time, not for real data. See README.md and docs/design.md.
"""

from .leapfrog import decrypt, encrypt, permute, unpermute

__all__ = ["encrypt", "decrypt", "permute", "unpermute"]
