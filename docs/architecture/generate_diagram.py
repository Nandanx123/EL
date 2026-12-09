"""Generate a PNG of the current SentinelX live data path."""
from __future__ import annotations

from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

OUT = Path(__file__).with_name("architecture_diagram.png")
NODES = [
    ("Host interface", "Npcap capture"),
    ("Flow extraction", "CICFlowMeter records"),
    ("Classification", "Optional live model\n+ context indicators"),
    ("Triage", "Risk score + priority"),
    ("Correlation", "Related review signals"),
    ("Analyst view", "Streamlit dashboard"),
]


def main() -> None:
    fig, ax = plt.subplots(figsize=(15, 3.5), facecolor="#07100a")
    ax.set_facecolor("#07100a")
    ax.set_xlim(0, 15)
    ax.set_ylim(0, 3.5)
    ax.axis("off")
    x_positions = [0.35, 2.85, 5.35, 7.85, 10.35, 12.85]
    for i, ((title, detail), x) in enumerate(zip(NODES, x_positions)):
        box = FancyBboxPatch((x, 1.15), 1.8, 1.2, boxstyle="round,pad=0.08",
                             linewidth=1.5, edgecolor="#44e879", facecolor="#0b1710")
        ax.add_patch(box)
        ax.text(x + .9, 1.95, title, ha="center", va="center", color="#c9ffd8",
                fontsize=11, fontweight="bold")
        ax.text(x + .9, 1.52, detail, ha="center", va="center", color="#91b99d",
                fontsize=8.5)
        if i < len(NODES) - 1:
            ax.annotate("", xy=(x + 2.42, 1.75), xytext=(x + 1.88, 1.75),
                        arrowprops={"arrowstyle": "->", "color": "#44e879", "lw": 1.6})
    ax.text(7.5, 3.0, "SENTINELX · LIVE FLOW TRIAGE", ha="center", va="center",
            color="#62ff8b", fontsize=15, fontweight="bold")
    ax.text(7.5, .55, "Software path only · capture-held-out model evaluation failed; see docs/OBJECTIVE_STATUS.md",
            ha="center", va="center", color="#e9c46a", fontsize=9)
    fig.savefig(OUT, dpi=160, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"Wrote {OUT}")


if __name__ == "__main__":
    main()
