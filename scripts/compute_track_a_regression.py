"""
scripts/compute_track_a_regression.py
======================================

Topic 14 - ECC Cryptanalysis - Track A §A.
Ước lượng số mũ tăng trưởng (slope) của chi phí từng thuật toán ECDLP bằng
hồi quy tuyến tính OLS trên thang log-log:

    ln(total_ec_ops) = slope * ln(subgroup_order) + intercept

Cơ sở lý thuyết:
  - Exhaustive Search : O(n)        -> slope ly thuyet ~ 1.0
  - BSGS              : O(sqrt(n))  -> slope ly thuyet ~ 0.5
  - Pollard's Rho     : O(sqrt(n))  -> slope ly thuyet ~ 0.5
  - Pohlig-Hellman    : phu thuoc do min (smoothness) cua n, KHONG co
                         slope ly thuyet co dinh tren n ngau nhien.
  - Khoang tin cay 95% cho he so hoi quy OLS dung phan phoi Student-t voi
    bac tu do df = n_diem - 2 (Draper & Smith, "Applied Regression
    Analysis", chuong 1-2). 

Input:
    data/D2_ecdlp_benchmarks.csv
    Cot toi thieu can co: algorithm, subgroup_order, total_ec_ops.

Output:
    data/D2_track_a_regression_summary.csv

Chay:
    python(3) scripts/compute_track_a_regression.py \
        --input data/D2_ecdlp_benchmarks.csv \
        --output data/D2_track_a_regression_summary.csv
"""

from __future__ import annotations

import argparse
import csv
import math
from pathlib import Path

try:
    import numpy as np
except ImportError as exc:  # pragma: no cover
    raise SystemExit("Can numpy: pip install numpy") from exc

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = ROOT_DIR / "data" / "D2_ecdlp_benchmarks.csv"
DEFAULT_OUTPUT = ROOT_DIR / "data" / "D2_track_a_regression_summary.csv"

# Slope ky vong theo ly thuyet do phuc tap ECDLP generic (None = khong co).
THEORETICAL_SLOPE = {
    "exhaustive": 1.0,
    "bsgs": 0.5,
    "pollard_rho": 0.5,
    "pohlig_hellman": None,
}
# Dung sai cho phep quanh slope ly thuyet de gan nhan PASS.
TOLERANCE = 0.15

# Bang t-critical hai duoi, do tin cay 95% (alpha=0.05), tra theo bac tu do.
_T_TABLE = {
    1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
    6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
    11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131,
    16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
    21: 2.080, 22: 2.074, 23: 2.069, 24: 2.064, 25: 2.060,
    26: 2.056, 27: 2.052, 28: 2.048, 29: 2.045, 30: 2.042,
}


def t_critical(df: int) -> float:
    """Tra ve gia tri t hai duoi (95%) theo bac tu do df; voi df>30 dung
    xap xi chuan (1.96), vi phan phoi t hoi tu ve chuan khi df lon."""
    if df <= 0:
        return float("nan")
    if df in _T_TABLE:
        return _T_TABLE[df]
    if df > 30:
        return 1.96
    # noi suy tuyen tinh don gian giua 2 moc gan nhat trong bang
    lower = max(k for k in _T_TABLE if k < df)
    upper = min(k for k in _T_TABLE if k > df)
    frac = (df - lower) / (upper - lower)
    return _T_TABLE[lower] + frac * (_T_TABLE[upper] - _T_TABLE[lower])


def ols_slope_with_ci(x: np.ndarray, y: np.ndarray, conf: float = 0.95):
    """Hoi quy OLS bac 1: y = slope*x + intercept.
    Tra ve dict voi slope, intercept, se_slope, ci_low, ci_high, r_squared,
    n_points, dof. CI tinh theo Student-t (xem t_critical)."""
    n = len(x)
    result = {"n_points": n}
    if n < 2:
        result.update(slope=math.nan, intercept=math.nan, se_slope=math.nan,
                      ci_low=math.nan, ci_high=math.nan, r_squared=math.nan,
                      dof=0)
        return result

    slope, intercept = np.polyfit(x, y, 1)
    y_pred = slope * x + intercept
    resid = y - y_pred
    ss_res = float(np.sum(resid ** 2))
    ss_tot = float(np.sum((y - y.mean()) ** 2))
    r_squared = 1.0 - ss_res / ss_tot if ss_tot > 0 else float("NaN")

    dof = n - 2
    if dof < 1:
        result.update(slope=slope, intercept=intercept, se_slope=math.nan,
                      ci_low=math.nan, ci_high=math.nan,
                      r_squared=r_squared, dof=dof)
        return result

    s2 = ss_res / dof
    sxx = float(np.sum((x - x.mean()) ** 2))
    se_slope = math.sqrt(s2 / sxx) if sxx > 0 else float("nan")
    tcrit = t_critical(dof)
    ci_low = slope - tcrit * se_slope
    ci_high = slope + tcrit * se_slope

    result.update(slope=slope, intercept=intercept, se_slope=se_slope,
                  ci_low=ci_low, ci_high=ci_high, r_squared=r_squared,
                  dof=dof)
    return result


def load_rows(input_path: Path) -> list[dict]:
    if not input_path.exists():
        raise FileNotFoundError(
            f"Khong tim thay {input_path}. Hay chay "
            f"scripts/run_ecdlp_baselines.ipynb (Buoc 5) truoc de sinh file."
        )
    with input_path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

def extract_xy(rows):
    xs, ys = [], []
    for row in rows:
        try:
            if row.get("recovered", "").lower() != "true" or row.get("timeout", "").lower() == "true":
                continue
            bits = float(row["n_bits"])
            ops = float(row["operations"])
            if ops <= 0: continue
            xs.append(bits * math.log(2))   # ln(n) ≈ n_bits * ln2
            ys.append(math.log(ops))
        except (KeyError, ValueError, TypeError):
            continue
    return np.array(xs), np.array(ys)


def verdict(algo: str, slope: float) -> str:
    theory = THEORETICAL_SLOPE.get(algo)
    if theory is None or math.isnan(slope):
        return "N/A (khong co slope ly thuyet co dinh)"
    return "PASS" if abs(slope - theory) <= TOLERANCE else "INCONCLUSIVE"


def run(input_path: Path, output_path: Path) -> list[dict]:
    rows = load_rows(input_path)
    algorithms = sorted({r["algorithm"] for r in rows if r.get("algorithm")})

    summary = []
    for algo in algorithms:
        algo_rows = [r for r in rows if r.get("algorithm") == algo]
        x, y = extract_xy(algo_rows)
        if len(x) < 3:
            summary.append({
                "algorithm": algo, "n_points": len(x),
                "slope": math.nan, "ci95_low": math.nan, "ci95_high": math.nan,
                "r_squared": math.nan, "theoretical_slope": THEORETICAL_SLOPE.get(algo),
                "verdict": "SKIP (can >=3 diem du lieu)",
            })
            continue
        fit = ols_slope_with_ci(x, y)
        summary.append({
            "algorithm": algo,
            "n_points": fit["n_points"],
            "slope": round(fit["slope"], 4),
            "ci95_low": round(fit["ci_low"], 4) if not math.isnan(fit["ci_low"]) else math.nan,
            "ci95_high": round(fit["ci_high"], 4) if not math.isnan(fit["ci_high"]) else math.nan,
            "r_squared": round(fit["r_squared"], 4),
            "theoretical_slope": THEORETICAL_SLOPE.get(algo),
            "verdict": verdict(algo, fit["slope"]),
        })

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["algorithm", "n_points", "slope", "ci95_low", "ci95_high",
                  "r_squared", "theoretical_slope", "verdict"]
    with output_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(summary)

    return summary


def to_markdown(summary: list[dict]) -> str:
    header = ("| Algorithm | n điểm | Slope | CI 95% | R² | Slope lý thuyết | Kết luận |\n"
              "|---|---:|---:|---|---:|---:|---|\n")
    lines = []
    for row in summary:
        slope_txt = "-" if math.isnan(row["slope"]) else f"{row['slope']:.3f}"
        ci_txt = ("-" if math.isnan(row["ci95_low"]) or math.isnan(row["ci95_high"])
                  else f"[{row['ci95_low']:.3f}, {row['ci95_high']:.3f}]")
        r2_txt = "-" if math.isnan(row["r_squared"]) else f"{row['r_squared']:.3f}"
        theory = row["theoretical_slope"]
        theory_txt = "-" if theory is None else f"{theory:.1f}"
        lines.append(
            f"| {row['algorithm']} | {row['n_points']} | {slope_txt} | {ci_txt} | "
            f"{r2_txt} | {theory_txt} | {row['verdict']} |"
        )
    return header + "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT,
                         help="Duong dan toi D2_ecdlp_benchmarks.csv")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT,
                         help="Duong dan ghi file tong hop ket qua hoi quy")
    args = parser.parse_args()

    summary = run(args.input, args.output)

    print(f"Da ghi {len(summary)} dong vao {args.output}\n")
    print(to_markdown(summary))


if __name__ == "__main__":
    main()