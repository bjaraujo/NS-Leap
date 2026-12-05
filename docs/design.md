# Leapfrog-512 and NS-Leap: design notes

> **Research prototype. Unanalysed. Do not use it for real data.** "Novel" here means the design is new, not that it is secure. Showing security takes years of public cryptanalysis by other people. For real use, pick AES-GCM, ChaCha20-Poly1305 or Ascon.

Code: [`nsleap/leapfrog.py`](../nsleap/leapfrog.py). Tests: [`tests/test_leapfrog.py`](../tests/test_leapfrog.py). Demo: `python examples/leapfrog_demo.py`. Interactive page: `viz/leapfrog.html` (watch a flipped bit spread, switch between versions 1–3, the linear variant and uniform rotations, and run the attacks). Encrypt your own text: `viz/ns_leap.html`. Standard library only.

## The idea

Physics-inspired and chaos-based ciphers have a poor record: they usually fail through finite precision, low-dimensional dynamics or periodicity, and often the physics contributes no security at all. This design uses a part of the physics whose properties are exact rather than approximate.

- **An incompressible flow preserves volume.** Mathematically, it maps states one-to-one onto states, so it is a bijection. The core of a symmetric cipher is a bijection mixed by a key.
- **Physics has an exactly reversible way to discretize it:** the leapfrog (Störmer–Verlet) integrator run on an integer grid. Levesque and Verlet (1993) and the JANUS integrator (2017) use this to get time-reversal that is exact bit for bit. Each half-step updates one set of variables using only the other set, a *shear*. A shear is undone by subtracting the same amount.
- **Cryptographers call that structure a Feistel network.** Leapfrog-512 borrows the kick–drift–kick shape of velocity Verlet. It is not a simulation of any physical system: the physics supplies the structure, not the security.

## The permutation

The state is a loop of 8 cells on a staggered grid. Each cell holds a pressure word P[i] and a velocity word V[i], both 32 bits, so the state is 512 bits. One round of version 3 (the current one) has five steps. Indices are taken around the loop, mod 8.

| Step | Operation | Fluid analogue | Crypto role |
|---|---|---|---|
| kick | s = P[i] + rotl(P[i+1], a_i); f = (rotl(s, b_i) ⊕ P[i+3]) + rotl(P[i+5], e_i); f ⊕= P[i+2] ∧ ¬P[i+6]; f += rotl(P[i+4] ∧ P[i+7], f_i); V[i] += f | near and far pressures push velocity (pressure in an incompressible flow is non-local) | Feistel half-round: nonlinear from the additions and the AND |
| drift | g = rotl(V[i−1] + V[i], d_i) + V[i+4]; g ⊕= V[i+2] ∧ ¬V[i+6]; g += rotl(V[i+3] ∧ V[i+5], f_i); P[i] ⊕= g | near and far velocities carry pressure | Feistel half-round |
| kick | the same kick again, from the new pressures | velocity Verlet: kick, drift, kick | third Feistel half-round |
| advect | P moves 1 cell, V moves 3 cells | transport around the loop | word permutation that spreads changes |
| force | P[0] ⊕= round constant | external forcing | breaks the symmetry between rounds |

There are 24 rounds (16 until 2026-12-04, then 20, then 24). `unpermute` runs the same steps backwards and gives an exact inverse, which plays the role of time reversal.

**The nonlinear term.** The modular additions and the AND terms do the job of u·∇u in Navier–Stokes. Addition is nonlinear only through its carries, so its lowest bit is plain XOR. The AND terms make every bit position nonlinear. With `linear=True` the additions become XOR and the ANDs are dropped. The map is then linear over GF(2), and the tests recover its key by Gaussian elimination. This is the same lesson as the encrypted heat equation: linear dynamics give no security.

## NS-Leap: the AEAD built on it

Everything around the permutation follows standard, well-studied patterns:

- **Keystream:** ChaCha-style counter mode. Block j is `permute(key ‖ nonce ‖ j ‖ const) + input`, giving 64 bytes per block.
- **MAC:** a keyed sponge over the associated data and the ciphertext (encrypt-then-MAC). The key goes into the capacity (P), data is absorbed 32 bytes at a time into V, and the lengths are absorbed last.
- **Sizes:** 256-bit key, 128-bit nonce, 128-bit tag. Block 0 of the keystream keys the MAC, as in ChaCha20-Poly1305.

## What the self-attacks found

The design changed three times because of attacks run against it. Versions 1 and 2 are still in the code (`version=1`, `version=2`) so the tests can keep showing what changed.

1. **The uniform loop had a tiny period. Found and fixed before version 1.** At first, every cell used the same rotation amounts. In the linear variant, 16 rounds were then exactly the identity: every input came back unchanged. A map that treats every cell alike commutes with the loop shift. Over GF(2), the loop ring is GF(2)[X]/(X⁸+1) = GF(2)[X]/(X+1)⁸, and maps in that ring have small orders that are powers of two. This is the same periodicity that breaks Arnold cat-map ciphers. Giving each cell its own rotation amounts, a non-uniform medium, raised the order of one linear round to 512 in versions 1 and 2, and to exactly 256 in version 3. [`analysis/linear_order.py`](../analysis/linear_order.py) computes it: the round matrix M satisfies M²⁵⁶ = I and M¹²⁸ ≠ I. An order that is a power of two also means the linear part is unipotent (M + I is nilpotent), so the nonlinear terms must carry the security.
2. **Version 1 was broken at every round count. Fixed in version 2.** Its drift saw only V[i−1] + V[i]. Flipping the top bit of all 8 velocity words adds 2³¹ to both terms, which adds 2³² ≡ 0 to the sum, so the pressures never noticed. The kick's addition passes a top-bit flip through unchanged, and the advection moves a uniform pattern onto itself. So the difference came out exactly as it went in: a probability-1 trail through any number of rounds. In physics this is Galilean invariance: adding the same velocity everywhere changes nothing. A symmetry of the equations became an attack on the cipher.
   - **It allowed a real forgery.** The MAC absorbs data into V, so flipping those 8 bits in two consecutive 32-byte blocks of associated data makes the differences cancel inside the sponge, and the old tag still verifies. A test demonstrates the forgery on version 1 and its failure on version 2.
   - **The single-bit attack never saw it,** because the flaw needs 8 bits flipped at once. A cube test found it: summing the output over 256 related inputs. Every output bit summed to a constant, even at 16 rounds.
   - **The fix couples each cell to distant cells,** as pressure is non-local in an incompressible flow, and adds AND terms. A full search of all 2¹⁶ difference patterns built from the top bit, or the bottom bit, of each word found no probability-1 trail over 2 rounds in version 2. The same search finds exactly the Galilean one in version 1.
3. **Version 2 still had predictable bits after 2 rounds. Version 3 fixes that.** After 2 rounds, 299 of the 512 input bits each had some output bit that flipped every time, or never: 22,879 predictable (input, output) pairs in all. Bigger cubes (12 bits) and a chi-square test over all 512 outputs reached no further than 2 rounds, so the limit was per-round mixing. Version 3 uses the full velocity-Verlet step, kick, drift, kick, so velocity is updated from the pressures both before and after the drift. It also adds one more AND coupling per half-step. After 2 rounds it leaves no predictable pairs at all. Kick-drift-kick on its own left 5; the extra ANDs removed those. A round costs about 1.6× as much as before.
4. **The linear variant loses a few key bits.** With every nonlinear term removed, only 247 of the 256 key bits (at 24 rounds) affect the keystream. Gaussian elimination on 3 known blocks recovers an equivalent key that decrypts every block. In the real cipher, the same linear model gives a wrong key.
5. **How many rounds our attacks reach, for each version:**

| Attack | Version 1 | Version 2 | Version 3 |
|---|---|---|---|
| Galilean trail (probability 1) | all rounds | none found | none found (1-round search over all 2¹⁶ top-bit and bottom-bit patterns) |
| Deterministic output bit after a single-bit flip (all 512 input bits) | 4 rounds | 2 rounds | 1 round |
| Bias after a single-bit flip, confirmed with 32,768 samples | 4 rounds | 2 rounds | 2 rounds (about 0.15, not deterministic); round 3 is at the noise level |
| Cube test (8-bit cubes; 12-bit for v2; 8 to 24 bits for v3) | all rounds | 2 rounds | 1 round |

Version 3 uses 24 rounds: 12× the best round count our attacks reach, a larger ratio than ChaCha20 (20 rounds) against its 7-round attacks, and each round does 1.5× the half-steps of version 2. It used 16 rounds until the challenge below was written, then 20. A professional analysis (complete differential and linear trail search, differential-linear, rotational, integral and algebraic attacks) would almost certainly reach more rounds. These are the simple attacks one person ran in an afternoon, and version 1 shows how much one missed idea matters.

6. **Automated trail search (version 3).** [`analysis/trails.py`](../analysis/trails.py) writes the permutation as a graph of word operations and asks a CP-SAT solver (Google OR-Tools, `pip install ortools`) for the best differential and linear trails. Addition follows Lipmaa–Moriai (differences) and Wallén (masks), AND gates cost one bit per active bit, and [`tests/test_trails.py`](../tests/test_trails.py) checks every local rule against brute force on 5-bit words. Weight is −log₂ of the probability or correlation; the solver returns the best trail it finds and a proven lower bound for the model.

| Rounds | Differential: best found | Differential: lower bound | Linear: best found | Linear: lower bound |
|---|---|---|---|---|
| 1 | 22 | 21 | 6 | 6 (optimal) |
| 2 | 132 | 42 (solver: 33) | 46 | 22 |

The 2-round searches ran for 30 and 20 minutes and stopped far from optimal, so the true 2-round optimum lies between the two columns. The 2-round differential bound of 42 is better than the solver's own 33: the rounds of a trail are themselves one-round trails, so t rounds weigh at least 21t. In the model, a 24-round trail therefore weighs at least 504.

The first version of the model treated every AND gate as independent, the usual simplification. It then reported the Galilean flip (top bit of all 8 velocities) as a 1-round trail of weight 16 that repeats every round. Random pairs never follow it (0 of 2²⁰). For the flip to pass the drift, each cell needs the top bits of V[j] and V[j+4] to differ and those of V[j] and V[j+2] to differ, and no assignment of 8 bits does both. The model now gives each value bit read by an AND gate a single shared variable, which rejects that trail; the table uses that model. The flip is still cancelled exactly by the drift's sum V[i−1] + V[i], and only this contradiction stops it. A variant that rotates V[i] inside that sum removes the cancellation, but its bounds were no better (1 round: 22/21; 2 rounds: 143 found, solver bound 35, 42 by the same argument), so version 3 is unchanged.

Caveats: additions are still treated as independent, an AND condition imposed twice is still counted twice, and a differential or linear hull can be stronger than its best trail. These are model bounds, not proofs.

7. **Larger cubes, algebraic degree and rotational pairs.** [`analysis/run_distinguishers.py`](../analysis/run_distinguishers.py) places cubes of 8 to 24 bits only where an attacker has them (V0–V5 for the keystream, all of V for the permutation with a secret P): 480 configurations over 1 to 4 rounds. Every cube distinguishes 1 round; none shows anything at 2 or more. A naive degree upper bound ([`analysis/degree.py`](../analysis/degree.py)) is already at the maximum for every output bit after 2 rounds, so it certifies nothing. Rotational pairs of the permutation (all 31 rotations, 2^22 inputs each) show a bias after 1 round and none after 2 to 4, with or without the round constants. That is a related-key test of the permutation, not a search for low-probability rotational-XOR trails, which has not been done. Logs are in [`analysis/results/`](../analysis/results/).

8. **Statistical test battery (PractRand).** [`bench/`](../bench/) holds a C keystream generator for NS-Leap and reduced-round ChaCha, checked against the Python code, RFC 8439 and an independent ChaCha, and a script that pipes it into PractRand 0.96. Results, with two keys each ([`bench/results/practrand.md`](../bench/results/practrand.md)):

| Rounds | NS-Leap | ChaCha |
|---|---|---|
| 1 | fails at 1–2 KB | fails at 1 KB |
| 2 | fails at 64 MB and 1 GB | fails at 2–4 KB |
| 3 | passes 32 GB | fails at 2 and 4 GB |
| 4 | passes 32 GB | passes 32 GB |
| full (24 / 20) | passes 32 GB | passes 32 GB |

Per round NS-Leap mixes more; per word operation ChaCha is cheaper (a round costs about six times as much in NS-Leap). A generic battery sees only one key's keystream, so it cannot find structure that needs chosen inputs, such as the version 1 Galilean trail. Passing is necessary, not sufficient.

Avalanche from one flipped bit (version 3, from the demo):

| Rounds | 1 | 2 | 3 | 4 | 5 | 8 | 16 |
|---|---|---|---|---|---|---|---|
| Output bits changed (ideal 256) | 186 | 258 | 255 | 256 | 255 | 243 | 254 |

Version 2 changed only 35 bits after 1 round; version 3 changes 186. Avalanche alone is not evidence of security, though: version 1 changed about 259 bits at 16 rounds and was still broken at every round count.

## Public challenge

[`challenge/CHALLENGE.md`](../challenge/CHALLENGE.md) is a self-contained cryptanalysis challenge to give to other people or AIs. It contains the full algorithm (version 3, **16 rounds**, the setting before the moves to 20 and then 24), a secret message, and a known-plaintext pair sealed with the same key. The key is in `challenge/SECRET_key_do_not_share.txt`, which is not part of the challenge. [`challenge/ns_leap_reference.py`](../challenge/ns_leap_reference.py) is the standalone 16-round reference code, checked against `nsleap/leapfrog.py`.

## What is new, and what is borrowed

| Part | Status |
|---|---|
| Feistel and generalized-Feistel structure | Borrowed: Feistel (1973); generalized Feistel networks are standard |
| Add-rotate-XOR round operations | Borrowed: Salsa20/ChaCha, Speck, Threefish |
| Counter-mode keystream with feed-forward | Borrowed: Salsa20/ChaCha |
| Keyed sponge MAC | Borrowed: Keccak and Ascon family |
| Bit-reversible integer leapfrog | Borrowed from physics: Levesque–Verlet (1993), JANUS (2017) |
| **Leapfrog-512: this kick/drift/advect/force round on an 8-cell staggered loop, with non-local coupling, AND terms and per-cell rotations** | **New, as far as a short search found.** The specific permutation is the only new piece. |
| The view of a volume-preserving flow as a cipher permutation | An explanatory framing, not a security property. Every block cipher is a bijection. |

## What is not claimed

- No security level. The 256-bit key size is not a 256-bit security claim.
- No proof. Sponge and counter-mode proofs assume an ideal permutation, and Leapfrog-512 has not been shown to behave like one.
- No constant-time implementation. Python integers are not constant-time.
- No advantage over ChaCha20-Poly1305 or Ascon. It is slower and unanalysed.
- No connection to Navier–Stokes hardness. No physics problem is being solved. The physics supplies the structure, and the security, if any, comes from the ARX-and-AND mixing.

## Sources

- [JANUS: a bit-wise reversible integrator for N-body dynamics](https://arxiv.org/pdf/1704.07715) (Rein and Tamayo, 2017). It builds on the Levesque–Verlet bit-reversible integrator.
- [Symplectic integration without roundoff error](https://arxiv.org/pdf/astro-ph/9408024): lattice shear maps are exactly symplectic.
- [Breaking an image encryption scheme based on Arnold map and Lucas series](https://arxiv.org/pdf/1910.11678), and [A review of cryptosystems based on multi-layer chaotic mappings](https://arxiv.org/pdf/2208.06002): cat-map periodicity and attacks on it.
- [Error-function attack on chaos-synchronization schemes](https://arxiv.org/pdf/nlin/0305015): attacks a scheme built on a Navier–Stokes oscillator. No cipher based on Burgers or Navier–Stokes was found.
