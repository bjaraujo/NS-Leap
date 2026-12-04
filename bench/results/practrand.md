# PractRand sweep: NS-Leap against ChaCha

## 1 GB cap

PractRand 0.96, `RNG_test stdin32 -tlmin 1KB -tlmax 1GB -multithreaded`, core test set.
Both ciphers in counter mode with the input added back, a fixed random key and nonce
(two keys: seed 1 and seed 2), block counter from 0. Generator: `bench/ksgen.c`,
checked against `nsleap/leapfrog.py`, RFC 8439 and the `cryptography` package.
ChaCha rounds alternate column and diagonal (ChaCha20 = 20 rounds), the usual
convention in reduced-round cryptanalysis.

| Rounds | NS-Leap, key 1 | NS-Leap, key 2 | ChaCha, key 1 | ChaCha, key 2 |
|---|---|---|---|---|
| 1 | fails at 2 KB | fails at 1 KB | fails at 1 KB | fails at 1 KB |
| 2 | fails at 64 MB | fails at 1 GB | fails at 4 KB | fails at 2 KB |
| 3 | passes 1 GB | passes 1 GB | passes 1 GB | passes 1 GB |
| 4, 5, 6 | pass 1 GB | pass 1 GB | pass 1 GB | pass 1 GB |
| 8 | | | pass 1 GB | pass 1 GB |
| 20 (ChaCha) / 24 (NS-Leap) | passes 1 GB | passes 1 GB | passes 1 GB | passes 1 GB |

Reading:

- Both ciphers fail at 2 rounds and pass from 3 rounds, up to 1 GB.
- At 2 rounds NS-Leap survives far longer (64 MB to 1 GB, against 2 to 4 KB). An NS-Leap
  round does about six times the work of a ChaCha round (about 290 word operations
  against 48), so per operation ChaCha mixes at least as fast.
- The 2-round failure agrees with our own attacks, which also reach 2 rounds.
- 1 GB is a small cap. A round count that passes here may fail at 64 GB or 1 TB, so
  these thresholds are lower bounds on where each cipher really starts passing.
- PractRand's own results table lists "chacha(3 rounds)" failing at 32 MB. Its
  implementation makes an odd third round a second diagonal round, so its 3-round
  variant is not the same function as ours.
- Passing a statistical battery is necessary, not sufficient. Generic tests on a keystream
  cannot see structured flaws such as the version 1 Galilean trail, which needs a chosen
  8-bit input difference.

Full logs: `bench/results/*_cap1GB_seed*.txt`.

## Extended to 10 GB

Same setup, `-tlmax 10GB`, on the round counts near the threshold.

| Rounds | NS-Leap, key 1 | NS-Leap, key 2 | ChaCha, key 1 | ChaCha, key 2 |
|---|---|---|---|---|
| 2 | fails at 64 MB | (failed at 1 GB above) | | |
| 3 | passes 10 GB | passes 10 GB | **fails at 2 GB** | **fails at 4 GB** |
| 4 | passes 10 GB | passes 10 GB | passes 10 GB | passes 10 GB |
| 20 (ChaCha) / 24 (NS-Leap) | passes 10 GB | passes 10 GB | passes 10 GB | passes 10 GB |

- At 10 GB, 3-round ChaCha fails (test DC6-9x1Bytes-1 on the low bits) and 3-round
  NS-Leap still passes. The thresholds are now: NS-Leap passes from 3 rounds, ChaCha
  from 4. Per round NS-Leap mixes more; per word operation ChaCha is still cheaper.
- Margins at this cap: NS-Leap 24/3 = 8x, ChaCha 20/4 = 5x.
- Full-round NS-Leap showed two results rated "unusual" (p about 1e-3 to 1e-4) among
  213 test results. PractRand expects a few of these by chance; they are not failures.
- 10 GB is still well short of the 1 TB usually quoted, so 3-round NS-Leap may yet fail
  at a larger size.

## Extended to 32 GB

Same setup, `-tlmax 32GB`, both keys.

| Rounds | NS-Leap, key 1 | NS-Leap, key 2 | ChaCha, key 1 | ChaCha, key 2 |
|---|---|---|---|---|
| 3 | passes 32 GB | passes 32 GB | (failed at 2 GB) | (failed at 4 GB) |
| 4 | passes 32 GB | passes 32 GB | passes 32 GB | passes 32 GB |
| 20 (ChaCha) / 24 (NS-Leap) | passes 32 GB | passes 32 GB | passes 32 GB | passes 32 GB |

- Every run ended with "no anomalies in 228 test result(s)" at 32 GB. Along the way a few
  results were rated "unusual", never worse, in NS-Leap and ChaCha runs alike (ChaCha20
  included); PractRand expects these by chance.
- Thresholds unchanged: NS-Leap passes from 3 rounds, ChaCha from 4.
