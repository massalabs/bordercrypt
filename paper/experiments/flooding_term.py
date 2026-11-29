#!/usr/bin/env python3
"""Single-snapshot statistical term of the flooding bound (Lemma 6.2 / Theorem 6.3).

Exact bound for the implemented pq-rerand v0.3.0 samplers (no Gaussian
approximation):

Let P~ be the exact discrete distribution of pq-rerand's 29-entry base CDT
sampler (support [-29, 29]) and F~ be the exact distribution of its 8-digit
base-4 integer flood sampler (support [-742730, 742730]). A freshly encrypted
block has randomness-coordinate law q_0 = F~ * P~, and after r public
re-randomizations its law is q_r = q_0 * P~^{*r}.

Define the one-step Hellinger distance
    h_1 = H(q_0, q_0 * P~) = sqrt( 1/2 sum_x (sqrt(q_0(x)) - sqrt(q_1(x)))^2 ).
By data processing (convolution contracts Hellinger distance) and the triangle
inequality (Hellinger is an L2 metric), for any r >= 0 and Delta >= 0:
    H(q_r, q_{r+Delta}) <= H(q_0, q_Delta) <= Delta * h_1.
By Hellinger tensorization across the 3N independent coordinates of each block
and across independent disclosed blocks b (1 - prod(1 - a_i) <= sum a_i),
    H^2(prod_b C_{0,b}, prod_b C_{1,b}) <= 3N * h_1^2 * sum_b Delta_b^2.
By Le Cam's inequality (TV <= sqrt(2) * H):
    TV(prod_b C_{0,b}, prod_b C_{1,b}) <= sqrt(6N) * h_1 * sqrt(sum_b Delta_b^2).

Because q_0 and q_1 have finite support [-742788, 742788], h_1 is computed
directly from pq-rerand's exact tables with no continuous-Gaussian assumption
and no separate sampler-error term:
    h_1 = 3.0431e-10   (vs ideal Gaussian 1 / (4*(kappa_f + 1)) = 2.9138e-10)
    sqrt(6N) * h_1 = 4.7706e-8   (vs ideal Gaussian sqrt(3N/8)/kappa_f = 4.5678e-8).

Usage
-----
    python3 flooding_term.py                  # exact pq-rerand v0.3.0 + ideal reference
    python3 flooding_term.py --ideal-only     # ideal Gaussian reference only (stdlib)
"""

import argparse
from math import floor, log1p, sqrt

N_DEFAULT = 4096
KAPPA_DEFAULT = 8.58e8
W_GRID = (1, 10, 100, 1_000, 10_000, 100_000, 1_000_000)
EPS_GRID = (1e-4, 1e-3, 1e-2, 0.05)

# Exact constant tables from pq-rerand v0.3.0 (rust_implem/src/sampling.rs, rev 6d9a18ba).
PQ_RERAND_CDT = (
    1_149_872_835_429_266_009, 3_340_023_666_152_832_879, 5_231_742_854_224_525_756,
    6_713_673_034_491_318_535, 7_766_573_326_200_196_560, 8_445_050_402_542_556_635,
    8_841_576_285_654_612_685, 9_051_758_678_878_186_098, 9_152_802_451_769_415_981,
    9_196_859_074_767_746_707, 9_214_281_206_174_004_122, 9_220_529_764_022_708_443,
    9_222_562_339_745_873_208, 9_223_161_995_634_596_966, 9_223_322_447_917_711_090,
    9_223_361_386_320_111_734, 9_223_369_956_674_611_013, 9_223_371_667_508_612_692,
    9_223_371_977_254_386_297, 9_223_372_028_116_140_534, 9_223_372_035_690_845_300,
    9_223_372_036_713_969_872, 9_223_372_036_839_307_003, 9_223_372_036_853_232_779,
    9_223_372_036_854_636_069, 9_223_372_036_854_764_321, 9_223_372_036_854_774_952,
    9_223_372_036_854_775_751, 9_223_372_036_854_775_805,
)

PQ_RERAND_FLOOD_CDT = (
    154_660_945, 458_983_279, 748_786_686, 1_015_914_794, 1_254_246_669, 1_460_068_347,
    1_632_115_122, 1_771_318_060, 1_880_335_682, 1_962_975_899, 2_023_612_191, 2_066_676_776,
    2_096_281_044, 2_115_979_620, 2_128_666_703, 2_136_575_950, 2_141_348_549, 2_144_136_090,
    2_145_712_009, 2_146_574_378, 2_147_031_149, 2_147_265_329, 2_147_381_540, 2_147_437_360,
    2_147_463_312, 2_147_474_991, 2_147_480_078, 2_147_482_223, 2_147_483_098, 2_147_483_443,
    2_147_483_575, 2_147_483_623, 2_147_483_640, 2_147_483_646,
)


def exact_one_step_hellinger():
    """Exact h_1 = H(F~ * P~, F~ * P~ * P~) for pq-rerand v0.3.0's tables."""
    import numpy as np

    top_b = len(PQ_RERAND_CDT)
    p_tilde = np.zeros(2 * top_b + 1, dtype=np.float64)
    below = 0
    for k, thr in enumerate((*PQ_RERAND_CDT, 1 << 63)):
        half = (thr - below) / float(1 << 64)
        p_tilde[top_b + k] += half
        p_tilde[top_b - k] += half
        below = thr

    top_f = len(PQ_RERAND_FLOOD_CDT)
    f_tilde = np.zeros(2 * top_f + 1, dtype=np.float64)
    below = 0
    for k, thr in enumerate((*PQ_RERAND_FLOOD_CDT, 1 << 31)):
        half = (thr - below) / float(1 << 32)
        f_tilde[top_f + k] += half
        f_tilde[top_f - k] += half
        below = thr

    # Exact convolution for x_0 + 4 x_1 + ... + 4^7 x_7 via three doubling steps
    for k in (4, 16, 256):
        high = np.zeros((len(f_tilde) - 1) * k + 1, dtype=np.float64)
        high[::k] = f_tilde
        f_tilde = np.convolve(f_tilde, high)

    q0 = np.convolve(f_tilde, p_tilde, mode="full")
    q1 = np.convolve(q0, p_tilde, mode="full")
    q0_pad = np.zeros_like(q1)
    q0_pad[top_b : top_b + len(q0)] = q0

    # Cancellation-free Hellinger^2: 1/2 sum (q0 - q1)^2 / (sqrt(q0) + sqrt(q1))^2
    denom = np.sqrt(q0_pad) + np.sqrt(q1)
    mask = denom > 0
    h2 = 0.5 * float(np.sum(((q0_pad[mask] - q1[mask]) / denom[mask]) ** 2))
    return sqrt(h2)


def f_kl(delta):
    """f(delta) = ln(1+delta) - delta/(1+delta), the ideal per-coordinate KL * 2."""
    if delta < 1e-3:
        return sum((-1) ** k * (k - 1) / k * delta ** k for k in range(2, 12))
    return log1p(delta) - delta / (1.0 + delta)


def kl_block(Delta, r, kappa, N):
    delta = Delta / (kappa + 1.0 + r)
    return 1.5 * N * f_kl(delta)


def tv_bound_ideal(blocks, kappa, N, r=0):
    kl = sum(mult * kl_block(Delta, r, kappa, N) for Delta, mult in blocks)
    return sqrt(kl / 2.0)


def tv_bound_linear(blocks, const):
    s2 = sum(mult * Delta * Delta for Delta, mult in blocks)
    return const * sqrt(s2)


def workload(d, W):
    """d disclosed slots, idle decoy, W hidden one-block appends:
    d*W data blocks with Delta = 1, 2d metadata blocks with Delta = W/2."""
    return ((1.0, d * W), (W / 2.0, 2 * d))


def sum_delta2(d, W):
    return sum(mult * Delta * Delta for Delta, mult in workload(d, W))


def max_w_linear(eps, d, const):
    """Largest integer W with const * sqrt(d W (1 + W/2)) < eps."""
    q = (eps / const) ** 2
    return floor(sqrt(1.0 + 2.0 * q / d) - 1.0)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--N", type=int, default=N_DEFAULT, help="lattice dimension")
    ap.add_argument("--kappa", type=float, default=KAPPA_DEFAULT,
                    help="flooding parameter kappa_f (for ideal Gaussian reference)")
    ap.add_argument("--r", type=float, default=0.0,
                    help="block age in smaller world for ideal Gaussian reference")
    ap.add_argument("--ideal-only", action="store_true",
                    help="skip exact table convolution (no numpy required)")
    args = ap.parse_args()
    N, kappa, r = args.N, args.kappa, args.r

    const_ideal = sqrt(3.0 * N / 8.0) / kappa
    if args.ideal_only:
        h1 = None
        const_impl = None
    else:
        h1 = exact_one_step_hellinger()
        const_impl = sqrt(6.0 * N) * h1

    print("# Single-snapshot flooding bound (Lemma 6.2 / Theorem 6.3).")
    print(f"# N = {N}, kappa_f = {kappa:.4g}")
    if h1 is not None:
        h_gauss = 1.0 / (4.0 * (kappa + 1.0))
        print(f"# Exact pq-rerand v0.3.0 one-step Hellinger: h_1 = {h1:.8e} "
              f"(vs Gaussian 1/(4(kappa_f+1)) = {h_gauss:.8e}, ratio {h1/h_gauss:.4f})")
        print(f"# Exact multi-block bound: TV <= sqrt(6N) * h_1 * sqrt(sum Delta_b^2) "
              f"= {const_impl:.6e} * sqrt(sum Delta_b^2)")
    print(f"# Ideal Gaussian reference: TV <= sqrt(3N/8)/kappa_f * sqrt(sum Delta_b^2) "
          f"= {const_ideal:.6e} * sqrt(sum Delta_b^2)")

    print("\n# Worked workload (d disclosed slots, idle decoy, W hidden appends):")
    if const_impl is not None:
        print(f"{'d':>3} {'W':>9} {'sumD2':>12} {'exact_impl':>12} {'ideal_gauss':>12}")
        for d in (1, 2):
            for W in W_GRID:
                blocks = workload(d, W)
                print(f"{d:>3} {W:>9} {sum_delta2(d, W):>12.4g} "
                      f"{tv_bound_linear(blocks, const_impl):>12.4e} "
                      f"{tv_bound_ideal(blocks, kappa, N, r):>12.4e}")
    else:
        print(f"{'d':>3} {'W':>9} {'sumD2':>12} {'ideal_gauss':>12}")
        for d in (1, 2):
            for W in W_GRID:
                blocks = workload(d, W)
                print(f"{d:>3} {W:>9} {sum_delta2(d, W):>12.4g} "
                      f"{tv_bound_ideal(blocks, kappa, N, r):>12.4e}")

    print("\n# Largest W keeping d = 2 bound below eps:")
    if const_impl is not None:
        print(f"{'eps':>8} {'exact_impl':>12} {'ideal_gauss':>12}")
        for eps in EPS_GRID:
            print(f"{eps:>8g} {max_w_linear(eps, 2, const_impl):>12} "
                  f"{max_w_linear(eps, 2, const_ideal):>12}")
    else:
        print(f"{'eps':>8} {'ideal_gauss':>12}")
        for eps in EPS_GRID:
            print(f"{eps:>8g} {max_w_linear(eps, 2, const_ideal):>12}")


if __name__ == "__main__":
    main()
