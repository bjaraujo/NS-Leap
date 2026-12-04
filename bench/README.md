# Statistical testing with PractRand

`ksgen.c` writes the keystream of NS-Leap or reduced-round ChaCha to stdout, and
`run_sweep.py` pipes it into PractRand's `RNG_test`, recording the length at which
each configuration first fails. Nothing is written to disk except the logs.

Both ciphers run in their normal counter mode: a fixed random key and nonce derived
from a seed, block counter 0, 1, 2, ..., and the input added back after the
permutation. ChaCha with `r` rounds alternates column and diagonal rounds, the usual
reduced-round convention, so `chacha 20` is ChaCha20.

## 1. Build the generator

```sh
cc -O3 -march=native -o bench/ksgen bench/ksgen.c          # Linux / macOS
clang -O3 -march=native -o bench/ksgen.exe bench/ksgen.c   # Windows (clang or MSVC)
```

Check it against the Python reference, RFC 8439 and an independent ChaCha:

```sh
bench/ksgen test                         # prints the paper's test vectors and the RFC 8439 block
python bench/check_ksgen.py bench/ksgen  # streamed output at several round counts
```

`check_ksgen.py` also compares ChaCha20 with the `cryptography` package if it is installed.

## 2. Get and build PractRand

PractRand is not included. Download `PractRand_0.96.zip` from
<https://sourceforge.net/projects/pracrand/files/> and unzip it so that
`bench/PractRand/src`, `bench/PractRand/include` and `bench/PractRand/tools` exist. Then:

```sh
cd bench/PractRand
g++ -O3 -std=c++14 -Iinclude -Itools -pthread -o RNG_test \
    tools/RNG_test.cpp src/*.cpp src/RNGs/*.cpp src/RNGs/other/*.cpp
```

On Windows with clang, add `-DWIN32` (PractRand's threading code checks for it), drop
`-pthread`, and name the output `RNG_test.exe`. If clang is older than your Visual
Studio's C++ library, also add `-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH`.

## 3. Run

```sh
python bench/run_sweep.py --cap 1GB
python bench/run_sweep.py --cap 32GB --nsleap 3 4 24 --chacha 4 20 --seed 2
```

Full logs and a summary table go to `bench/results/`. The results reported in the
paper are in [`results/practrand.md`](results/practrand.md), with the raw logs beside it.

A single pipe also works:

```sh
bench/ksgen nsleap 3 1 | bench/PractRand/RNG_test stdin32 -tlmin 1KB -tlmax 1GB -multithreaded
```

## Speed

On one core of a desktop PC, the plain scalar generator produces about 0.14 GB/s for
NS-Leap (24 rounds) and 0.77 GB/s for ChaCha20. These are unoptimized implementations;
NS-Leap's eight word functions per half-step are independent and should vectorize well.
