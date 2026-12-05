# NS-Leap

**Authenticated encryption from a reversible kick–drift–kick permutation.**

> **Research prototype. Do not use it to protect real data.** NS-Leap has been analysed only by its designer. "New" means the design is new, not that it is secure; that takes years of public cryptanalysis by other people. For real use, pick AES-GCM, ChaCha20-Poly1305 or Ascon.

NS-Leap is an authenticated encryption scheme (AEAD) with a 256-bit key, a 128-bit nonce and a 128-bit tag. Its modes are standard: a ChaCha-style counter-mode keystream and a keyed sponge MAC, in encrypt-then-MAC order. The new part is the permutation underneath, **Leapfrog-512**.

Leapfrog-512 works on a loop of eight cells. Each cell holds a 32-bit *pressure* word P and a 32-bit *velocity* word V, so the state is 512 bits. It borrows the shape of the velocity-Verlet (leapfrog) integrator that physicists use for simulations that run backwards bit for bit. One round is:

| Step | What it does |
|---|---|
| kick | each velocity gains an amount mixed from the pressures |
| drift | each pressure is XORed with an amount mixed from the velocities |
| kick | the same kick again, from the new pressures |
| advect | pressures move one cell around the loop, velocities three |
| force | a round constant is XORed into P₀ |

Each half-step changes one half of the state using only the other half, so each is a Feistel half-round and is undone exactly by subtracting the same amount. The mixing uses modular addition, rotation, XOR and AND, with rotation amounts that differ from cell to cell. There are 24 rounds.

The physics supplies the structure, not the security. It also supplies a list of things to avoid: three physical symmetries, a uniform medium, Galilean invariance and a half Verlet step, each turned out to be an attack, and the design breaks each one deliberately. [`docs/design.md`](docs/design.md) tells that story; the paper gives the full specification and analysis.

## Quick start

Python 3.8 or later, standard library only.

```python
from nsleap import encrypt, decrypt
import secrets

key, nonce = secrets.token_bytes(32), secrets.token_bytes(16)
sealed = encrypt(key, nonce, b"Meet me at the pond at noon.", b"to: Bob")
print(decrypt(key, nonce, sealed, b"to: Bob"))      # raises ValueError if anything was changed
```

Never reuse a nonce with the same key.

From the command line:

```sh
python examples/ns_leap_text.py encrypt "Meet me at the pond at noon." --label "to: Bob"
python examples/ns_leap_text.py decrypt KEY NONCE SEALED --label "to: Bob"
python examples/leapfrog_demo.py      # encrypt, catch tampering, watch the rounds mix
```

Two interactive pages run entirely in the browser; open them directly from disk:

- [`viz/ns_leap.html`](viz/ns_leap.html): seal a message, then try to tamper with it.
- [`viz/leapfrog.html`](viz/leapfrog.html): flip one bit and watch it spread; switch between the design's three versions, the linear variant and uniform rotations, and run the attacks.

Both pages check themselves against the Python implementation's test vectors when they load.

## Repository

| Path | Contents |
|---|---|
| [`nsleap/leapfrog.py`](nsleap/leapfrog.py) | Leapfrog-512 and NS-Leap. Versions 1 and 2 of the round are kept so the tests can show the attacks that retired them. |
| [`tests/`](tests/) | Inverses, test vectors, regression digests, the linear-variant key recovery, the version 1 forgery, avalanche, and checks of the trail-search model. |
| [`analysis/trails.py`](analysis/trails.py) | Differential and linear trail search with the CP-SAT solver of OR-Tools. |
| [`analysis/linear_order.py`](analysis/linear_order.py) | Exact order of the linearised round over GF(2). |
| [`analysis/distinguish.c`](analysis/distinguish.c), [`analysis/run_distinguishers.py`](analysis/run_distinguishers.py) | Cube and rotational distinguishers, with logs in [`analysis/results/`](analysis/results/). |
| [`analysis/degree.py`](analysis/degree.py) | Upper bounds on the algebraic degree. |
| [`bench/`](bench/) | C keystream generator for NS-Leap and reduced-round ChaCha, and the PractRand sweep with its results. |
| [`challenge/`](challenge/) | A public cryptanalysis challenge (16 rounds) with a self-contained reference implementation. |
| [`docs/design.md`](docs/design.md) | Design notes: how each attack shaped the design, and what is borrowed. |
| [`paper/`](paper/) | The paper ([`nsleap.pdf`](paper/nsleap.pdf)), its LaTeX source and the scripts that make its figures. |
| [`viz/`](viz/) | The two interactive pages. |

## Tests

```sh
python -m unittest discover -v
```

The trail-search tests need OR-Tools (`pip install ortools`) and are skipped without it. To rerun the analysis:

```sh
python -m analysis.trails diff 2 --time 600     # best two-round differential trail
python -m analysis.trails lin 1                 # best one-round linear trail
python -m analysis.linear_order                 # order of the linearised round
python -m analysis.degree                       # algebraic degree upper bounds
cc -O3 -march=native -o analysis/distinguish analysis/distinguish.c   # Windows: clang ... -o analysis/distinguish.exe
python analysis/run_distinguishers.py cubes     # cube sums, 1 to 4 rounds
python analysis/run_distinguishers.py rotational
```

The paper builds with `pdflatex nsleap.tex`, run twice in `paper/`. To regenerate its figures (needs matplotlib), run `python paper/make_figures.py` and then `python paper/plot_figures.py` from the repository root.

## What the analysis found

| Attack | Rounds reached (of 24) |
|---|---|
| Probability-one trail (all top-bit and bottom-bit patterns) | none found |
| Predictable output bit after a single-bit flip | 1 |
| Single-bit differential bias | 2 |
| Cube sums (8- to 24-bit cubes) | 1 |
| Rotational pairs, biased output bit (permutation only) | 1 |
| PractRand on the keystream, up to 32 GB | 2 (three rounds and more pass) |
| Linearization (key recovery) | only with the nonlinear terms removed |

In the CP-SAT model, no one-round differential trail has probability above 2⁻²¹, so no two-round trail above 2⁻⁴², and no two-round linear trail has correlation above 2⁻²². These are bounds for the model, not proofs about the cipher. No differential-linear, integral or division-property analysis and no rotational-XOR trail search has been done, and no useful upper bound on the algebraic degree is known beyond one round.

## Not claimed

- No security level. A 256-bit key is not a 256-bit security claim.
- No proof. The sponge and counter-mode arguments assume an ideal permutation, and Leapfrog-512 has not been shown to behave like one.
- No constant-time implementation. Python integers are not constant-time.
- No advantage over ChaCha20-Poly1305 or Ascon. NS-Leap is slower (about 5.5 times ChaCha20 in plain C) and far less analysed.

## Break it

Reduced-round attacks are the most useful result anyone could report: a distinguisher, key recovery or forgery on more than two rounds. The [challenge](challenge/CHALLENGE.md) has a secret message, a known-plaintext pair under the same key, and the complete algorithm. Please open an issue with what you find.

## Credits

Designed by B. Araujo. The design, reference implementation, cryptanalysis code and text were developed with the assistance of Claude, an AI model by Anthropic. The author reviewed the work and takes responsibility for it.

## License

Copyright 2026 B. Araujo.

- **Code** (everything except the paper and docs, including the interactive pages): [Apache License 2.0](LICENSE).
- **Paper and documentation** ([`paper/`](paper/) text, source and figures, and [`docs/`](docs/)): [Creative Commons Attribution 4.0 (CC BY 4.0)](paper/LICENSE.md).

See [`NOTICE`](NOTICE). The software is provided "as is", without warranty of any kind; see the license for details.
