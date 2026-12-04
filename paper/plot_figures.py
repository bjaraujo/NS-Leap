"""Plot paper figures from paper/figures/data.json (made by make_figures.py)."""
import json

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

plt.rcParams.update({"font.family": "serif", "font.size": 9, "axes.spines.top": False, "axes.spines.right": False})
RED = "#c1121f"
d = json.load(open("paper/figures/data.json"))
av, det = d["avalanche"]["3"], d["det"]["3"]

fig, ax = plt.subplots(figsize=(3.3, 2.3))
ax.plot(range(len(av)), av, marker="o", ms=3, color=RED)
ax.axhline(256, color="black", lw=0.6, ls="--")
ax.set_xlabel("rounds")
ax.set_ylabel("output bits changed")
ax.set_ylim(0, 300)
fig.tight_layout()
fig.savefig("paper/figures/avalanche.pdf")

fig, ax = plt.subplots(figsize=(3.3, 2.3))
ax.bar(range(1, len(det) + 1), det, color=RED, width=0.6)
for x, y in zip(range(1, len(det) + 1), det):
    ax.text(x, y, f"{y:,}", ha="center", va="bottom", fontsize=8)
ax.set_xlabel("rounds")
ax.set_ylabel("predictable bit pairs")
ax.set_xticks(range(1, len(det) + 1))
ax.set_ylim(0, max(det) * 1.2)
fig.tight_layout()
fig.savefig("paper/figures/deterministic.pdf")
print(av, det)
