#!/usr/bin/env python3
"""Generates Figure 1 (general principle: stripe rewrite + cover tick).

Outputs stripe_rewrite.{pdf,png} next to this script. The PDF is what the
paper includes; fonts are embedded as TrueType (fonttype 42) so the final
paper PDF passes font-embedding checks.
"""

from pathlib import Path

import matplotlib

matplotlib.rcParams["pdf.fonttype"] = 42
matplotlib.rcParams["ps.fonttype"] = 42

import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
import numpy as np

INK = "#1a1a1a"
MUTED = "#555555"
RULE = "#bdbdbd"
PAPER = "#ffffff"
ROW_BG = "#ececec"
STRIPE_BG = "#ffffff"
STRIPE_EDGE = "#5e5e5e"
RERAND = "#6a5730"

SESS = {
    0: {"face": "#c7d7e5", "changed": "#9bb8cc", "edge": "#3c6380", "deep": "#2c516c"},
    1: {"face": "#cde1c5", "changed": "#9fc892", "edge": "#3d6b37", "deep": "#31582c"},
    2: {"face": "#ebd5b2", "changed": "#d6b176", "edge": "#875c22", "deep": "#6a4819"},
}


def rbox(ax, x, y, w, h, fc, ec, lw=0.7, r=0.022, z=2):
    ax.add_patch(
        FancyBboxPatch(
            (x, y), w, h,
            boxstyle=f"round,pad=0,rounding_size={r}",
            facecolor=fc, edgecolor=ec, linewidth=lw, zorder=z,
        )
    )


def cell(ax, x, y, w, h, session, changed=False):
    c = SESS[session]
    rbox(ax, x, y, w, h, c["changed"] if changed else c["face"], c["edge"], lw=0.7, r=0.018, z=4)
    ax.text(
        x + w / 2, y + h / 2, f"$s_{session}$",
        ha="center", va="center", fontsize=6.4, color=c["deep"], zorder=5,
    )


def underbrace(ax, x0, x1, y, depth=0.055):
    xs = np.linspace(x0, x1, 36)
    ys = np.full_like(xs, y - depth * 0.40)
    ys[0] = y
    ys[-1] = y
    ys[1] = y - depth * 0.18
    ys[-2] = y - depth * 0.18
    mid = len(xs) // 2
    ys[mid] = y - depth
    ys[mid - 1] = y - depth * 0.65
    ys[mid + 1] = y - depth * 0.65
    ax.plot(xs, ys, color=INK, lw=0.75, solid_capstyle="round", zorder=6)
    return y - depth


def arrow(ax, cx, y0, y1, color, lw=0.85):
    # Shaft and head drawn separately so the line cannot poke past the tip.
    head = 0.040
    ax.plot([cx, cx], [y0, y1 + head + 0.004], color=color, lw=lw, zorder=5, solid_capstyle="butt")
    tri = np.array([
        [cx, y1],
        [cx - 0.020, y1 + head],
        [cx + 0.020, y1 + head],
    ])
    ax.add_patch(plt.Polygon(tri, closed=True, facecolor=color, edgecolor=color, lw=0.2, zorder=8))


def main():
    # Axes y-range is cropped to the drawn content (0.07..1.87); the figure
    # height keeps the same inch-per-data-unit scale as the 7.20-wide x axis
    # so proportions are unchanged.
    fig_w, fig_h = 7.20, 1.81
    fig, ax = plt.subplots(figsize=(fig_w, fig_h), dpi=300)
    ax.set_xlim(0, fig_w)
    ax.set_ylim(0.07, 1.87)
    ax.axis("off")
    fig.patch.set_facecolor(PAPER)
    ax.set_facecolor(PAPER)

    cell_w, cell_h, gap = 0.270, 0.255, 0.038
    group_pad = 0.040
    group_w = 3 * cell_w + 2 * gap
    stripe_gap = 0.12
    panel_w = 3 * (group_w + 2 * group_pad) + 2 * stripe_gap
    label_w = 0.17
    gutter = 0.34
    left_x = 0.10 + label_w
    divider_x = left_x + panel_w + gutter / 2
    right_x = divider_x + gutter / 2 + label_w
    assert left_x + panel_w < divider_x - 0.02, (left_x + panel_w, divider_x)
    assert right_x + panel_w < fig_w - 0.03, (right_x + panel_w, fig_w)

    before_y, after_y = 1.12, 0.38
    # inter-row gap: 1.22 - (0.40+0.255) = 0.565

    def gx(origin, st):
        return origin + st * (group_w + 2 * group_pad + stripe_gap)

    def file_band(origin, y):
        # Stripe boxes span [origin - group_pad, origin + panel_w - group_pad];
        # give the band an equal 0.03 margin on both sides.
        rbox(
            ax, origin - group_pad - 0.03, y - group_pad - 0.015,
            panel_w + 0.06, cell_h + 2 * group_pad + 0.03,
            ROW_BG, "#cfcfcf", lw=0.4, r=0.03, z=1,
        )

    def row_label(origin, y, text):
        ax.text(
            origin - 0.15, y + cell_h / 2, text,
            ha="center", va="center", fontsize=5.2, color=INK,
            rotation=90, zorder=3,
        )

    def stripe_group(origin, st, y):
        x0 = gx(origin, st)
        rbox(
            ax,
            x0 - group_pad, y - 0.022,
            group_w + 2 * group_pad, cell_h + 0.044,
            STRIPE_BG, STRIPE_EDGE, lw=0.85, r=0.028, z=2,
        )
        return x0

    def draw_panel(origin, title, sub, active, kinds, cover=False):
        ax.text(origin + panel_w / 2, 1.85, title, ha="center", va="top",
                fontsize=6.4, color=INK, fontweight="bold")
        ax.text(origin + panel_w / 2, 1.67, sub, ha="center", va="top",
                fontsize=5.2, color=MUTED)

        file_band(origin, before_y)
        file_band(origin, after_y)
        row_label(origin, before_y, "file before")
        row_label(origin, after_y, "file after")

        for st in range(3):
            x0 = stripe_group(origin, st, before_y)
            stripe_group(origin, st, after_y)
            ax.text(
                x0 + group_w / 2, before_y + cell_h + group_pad + 0.012,
                f"stripe {st}",
                ha="center", va="bottom", fontsize=5.6, color=MUTED, zorder=3,
            )
            for s in range(3):
                x = x0 + s * (cell_w + gap)
                cell(ax, x, before_y, cell_w, cell_h, s)
                cell(ax, x, after_y, cell_w, cell_h, s, changed=(st == active))

        x0 = gx(origin, active)
        y0, y1 = before_y - 0.008, after_y + cell_h + 0.008
        mid = (y0 + y1) / 2
        for s, kind in enumerate(kinds):
            cx = x0 + s * (cell_w + gap) + cell_w / 2
            color = SESS[1]["edge"] if kind == "enc" else RERAND
            arrow(ax, cx, y0, y1, color, lw=1.15 if kind == "enc" else 0.8)
            if kind == "enc":
                for lab, ly in zip(("Dec", "Update", "Enc"), (mid + 0.125, mid, mid - 0.125)):
                    ax.text(
                        cx, ly, lab,
                        ha="center", va="center", fontsize=4.3,
                        color=SESS[1]["deep"],
                        fontweight="normal", zorder=7,
                        bbox=dict(boxstyle="round,pad=0.03", fc=PAPER, ec="none", alpha=0.96),
                    )
            else:
                ly = (mid + 0.035 if s == 1 else mid - 0.04) if cover else mid - 0.10
                ax.text(
                    cx, ly, "ReRand",
                    ha="center", va="center", fontsize=4.3, color=RERAND, zorder=7,
                    bbox=dict(boxstyle="round,pad=0.035", fc=PAPER, ec="none", alpha=0.96),
                )

        brace_y = underbrace(
            ax, x0 - group_pad, x0 + group_w + group_pad, after_y - 0.035, depth=0.055,
        )
        ax.text(
            x0 + group_w / 2, brace_y - 0.022,
            f"stripe {active} of all sessions\nchanged unlinkably",
            ha="center", va="top", fontsize=5.2, color=INK, linespacing=1.15, zorder=6,
        )

    draw_panel(
        left_x, "(a)  Hidden write",
        r"User changes session $s_1$ plaintext corresponding to stripe 1",
        1, ["rerand", "enc", "rerand"],
        cover=False,
    )
    draw_panel(
        right_x, "(b)  Cover tick",
        "A uniformly random stripe is re-randomized (no key needed)",
        0, ["rerand", "rerand", "rerand"],
        cover=True,
    )

    ax.plot([divider_x, divider_x], [0.10, 1.85], color=RULE, lw=0.5, ls=(0, (1.0, 1.2)))

    out_dir = Path(__file__).resolve().parent
    out_png = out_dir / "stripe_rewrite.png"
    out_pdf = out_dir / "stripe_rewrite.pdf"
    fig.savefig(out_png, dpi=300, bbox_inches="tight", facecolor=PAPER, pad_inches=0.02)
    fig.savefig(out_pdf, bbox_inches="tight", facecolor=PAPER, pad_inches=0.02)
    plt.close(fig)
    print("left", f"{left_x:.2f}-{left_x+panel_w:.2f}", "div", f"{divider_x:.2f}",
          "right", f"{right_x:.2f}-{right_x+panel_w:.2f}", "fig_h", fig_h)


if __name__ == "__main__":
    main()
