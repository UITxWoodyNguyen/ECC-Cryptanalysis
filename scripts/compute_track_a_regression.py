"""
scripts/compute_track_a_regression.py
======================================

Topic 14 - ECC Cryptanalysis - Track A §A.
Ước lượng số mũ tăng trưởng (slope) của chi phí từng thuật toán ECDLP bằng
hồi quy tuyến tính OLS trên thang log-log:

    ln(operations) = slope * ln(subgroup_n) + intercept

Cơ sở lý thuyết:
  - Exhaustive Search : O(n)        -> slope lý thuyết ~ 1.0
  - BSGS              : O(sqrt(n))  -> slope lý thuyết ~ 0.5
  - Pollard's Rho     : O(sqrt(n))  -> slope lý thuyết ~ 0.5
  - Pohlig-Hellman    : phụ thuộc độ mịn (smoothness) của n, KHÔNG có
                         slope lý thuyết cố định trên n tổng quát.
  - Khoảng tin cậy 95% cho hệ số hồi quy OLS dùng phân phối Student-t với
    bậc tự do df = n_points - 2 (Draper & Smith, "Applied Regression
    Analysis", chương 1-2).

Input:
    data/D2_ecdlp_benchmarks.csv (algorithm, curve_id, n_bits, operations, recovered, timeout)
    data/D1_curves.csv           (curve_id, subgroup_n — dùng để lấy ln(n) chính xác)

Output:
    data/D2_track_a_regression_summary.csv

Chạy:
    python scripts/compute_track_a_regression.py
    python scripts/compute_track_a_regression.py --input data/D2_ecdlp_benchmarks.csv --d1 data/D1_curves.csv --output data/D2_track_a_regression_summary.csv
"""

from __future__ import annotations

import argparse
import csv
import math
import re
import subprocess
from pathlib import Path

try:
    import numpy as np
except ImportError as exc:  # pragma: no cover
    raise SystemExit("Can numpy: pip install numpy") from exc

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = ROOT_DIR / "data" / "D2_ecdlp_benchmarks.csv"
DEFAULT_D1 = ROOT_DIR / "data" / "D1_curves.csv"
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


def get_git_commit() -> str:
    """Return short HEAD git commit hash for reproducibility tracking."""
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=ROOT_DIR,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        if re.fullmatch(r"[0-9a-f]{7,40}", out):
            return out
    except Exception:
        pass
    return "0000000"


def t_critical(df: int) -> float:
    """Trả về giá trị t hai đuôi (95%) theo bậc tự do df; với df>30 dùng 1.96."""
    if df <= 0:
        return float("nan")
    if df in _T_TABLE:
        return _T_TABLE[df]
    if df > 30:
        return 1.96
    lower = max(k for k in _T_TABLE if k < df)
    upper = min(k for k in _T_TABLE if k > df)
    frac = (df - lower) / (upper - lower)
    return _T_TABLE[lower] + frac * (_T_TABLE[upper] - _T_TABLE[lower])


def ols_slope_with_ci(x: np.ndarray, y: np.ndarray, conf: float = 0.95) -> dict:
    """Hồi quy OLS bậc 1: y = slope*x + intercept với Student-t 95% CI."""
    n = len(x)
    result = {"n_points": n}
    if n < 2:
        result.update(
            slope=math.nan, intercept=math.nan, se_slope=math.nan,
            ci_low=math.nan, ci_high=math.nan, r_squared=math.nan, dof=0,
        )
        return result

    slope, intercept = np.polyfit(x, y, 1)
    y_pred = slope * x + intercept
    resid = y - y_pred
    ss_res = float(np.sum(resid ** 2))
    ss_tot = float(np.sum((y - y.mean()) ** 2))
    r_squared = 1.0 - ss_res / ss_tot if ss_tot > 0 else float("nan")

    dof = n - 2
    if dof < 1:
        result.update(
            slope=slope, intercept=intercept, se_slope=math.nan,
            ci_low=math.nan, ci_high=math.nan, r_squared=r_squared, dof=dof,
        )
        return result

    s2 = ss_res / dof
    sxx = float(np.sum((x - x.mean()) ** 2))
    se_slope = math.sqrt(s2 / sxx) if sxx > 0 else float("nan")
    tcrit = t_critical(dof)
    ci_low = slope - tcrit * se_slope
    ci_high = slope + tcrit * se_slope

    result.update(
        slope=float(slope), intercept=float(intercept), se_slope=se_slope,
        ci_low=ci_low, ci_high=ci_high, r_squared=r_squared, dof=dof,
    )
    return result


def load_rows(input_path: Path) -> list[dict]:
    """Load D2 ECDLP benchmark rows."""
    if not input_path.exists():
        raise FileNotFoundError(
            f"Không tìm thấy {input_path}. Hãy chạy "
            f"scripts/run_ecdlp_baselines.ipynb trước để sinh file."
        )
    with input_path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_subgroup_orders(d1_path: Path | None) -> dict[str, int]:
    """Load exact subgroup_n keyed by curve_id from D1_curves.csv."""
    if d1_path is None or not d1_path.exists():
        return {}
    orders: dict[str, int] = {}
    with d1_path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            cid = row.get("curve_id", "").strip()
            raw_n = row.get("subgroup_n", "").strip()
            if cid and raw_n.isdigit():
                n_val = int(raw_n)
                if n_val > 0:
                    orders[cid] = n_val
    return orders


def extract_xy(
    rows: list[dict],
    subgroup_orders: dict[str, int] | None = None,
) -> tuple[np.ndarray, np.ndarray, str]:
    """Extract (ln(n), ln(operations)) using exact D1 subgroup_n when available."""
    xs, ys = [], []
    exact_count = 0
    approx_count = 0
    for row in rows:
        try:
            if row.get("recovered", "").lower() != "true" or row.get("timeout", "").lower() == "true":
                continue
            ops = float(row["operations"])
            if ops <= 0:
                continue
            cid = row.get("curve_id", "").strip()
            if subgroup_orders and cid in subgroup_orders:
                xs.append(math.log(subgroup_orders[cid]))
                exact_count += 1
            else:
                bits = float(row["n_bits"])
                xs.append(bits * math.log(2))
                approx_count += 1
            ys.append(math.log(ops))
        except (KeyError, ValueError, TypeError):
            continue
    if approx_count == 0 and exact_count > 0:
        x_source = "exact_ln_subgroup_n"
    elif exact_count == 0:
        x_source = "approx_n_bits_ln2"
    else:
        x_source = "mixed_ln_subgroup_n_and_n_bits"
    return np.array(xs, dtype=float), np.array(ys, dtype=float), x_source


def verdict(algo: str, slope: float) -> str:
    """Compare empirical slope against theoretical complexity exponent."""
    theory = THEORETICAL_SLOPE.get(algo)
    if theory is None or math.isnan(slope):
        return "N/A (khong co slope ly thuyet co dinh)"
    return "PASS" if abs(slope - theory) <= TOLERANCE else "INCONCLUSIVE"


def run(input_path: Path, output_path: Path, d1_path: Path | None = DEFAULT_D1) -> list[dict]:
    """Compute log-log OLS regression summary across D2 algorithms and write CSV."""
    rows = load_rows(input_path)
    subgroup_orders = load_subgroup_orders(d1_path)
    git_commit = get_git_commit()
    algorithms = sorted({r["algorithm"] for r in rows if r.get("algorithm")})

    summary = []
    for algo in algorithms:
        algo_rows = [r for r in rows if r.get("algorithm") == algo]
        x, y, x_source = extract_xy(algo_rows, subgroup_orders=subgroup_orders)
        if len(x) < 3:
            summary.append({
                "algorithm": algo,
                "n_points": len(x),
                "slope": math.nan,
                "ci95_low": math.nan,
                "ci95_high": math.nan,
                "r_squared": math.nan,
                "theoretical_slope": THEORETICAL_SLOPE.get(algo),
                "verdict": "SKIP (can >=3 diem du lieu)",
                "x_source": x_source,
                "git_commit": git_commit,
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
            "x_source": x_source,
            "git_commit": git_commit,
        })

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "algorithm", "n_points", "slope", "ci95_low", "ci95_high",
        "r_squared", "theoretical_slope", "verdict", "x_source", "git_commit",
    ]
    with output_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, lineterminator="\n")
        w.writeheader()
        w.writerows(summary)

    return summary


def to_markdown(summary: list[dict]) -> str:
    """Format regression summary as a Markdown table."""
    header = (
        "| Algorithm | n điểm | Slope | CI 95% | R² | Slope lý thuyết | Kết luận | Nguồn x |\n"
        "|---|---:|---:|---|---:|---:|---|---|\n"
    )
    lines = []
    for row in summary:
        slope_txt = "-" if math.isnan(row["slope"]) else f"{row['slope']:.4f}"
        ci_txt = (
            "-"
            if math.isnan(row["ci95_low"]) or math.isnan(row["ci95_high"])
            else f"[{row['ci95_low']:.4f}, {row['ci95_high']:.4f}]"
        )
        r2_txt = "-" if math.isnan(row["r_squared"]) else f"{row['r_squared']:.4f}"
        theory = row["theoretical_slope"]
        theory_txt = "-" if theory is None else f"{theory:.1f}"
        lines.append(
            f"| {row['algorithm']} | {row['n_points']} | {slope_txt} | {ci_txt} | "
            f"{r2_txt} | {theory_txt} | {row['verdict']} | `{row['x_source']}` |"
        )
    return header + "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input", type=Path, default=DEFAULT_INPUT,
        help="Đường dẫn tới D2_ecdlp_benchmarks.csv",
    )
    parser.add_argument(
        "--d1", type=Path, default=DEFAULT_D1,
        help="Đường dẫn tới D1_curves.csv để lấy subgroup_n chính xác",
    )
    parser.add_argument(
        "--output", type=Path, default=DEFAULT_OUTPUT,
        help="Đường dẫn ghi file tổng hợp kết quả hồi quy",
    )
    args = parser.parse_args()

    summary = run(args.input, args.output, d1_path=args.d1)

    print(f"Đã ghi {len(summary)} dòng vào {args.output}\n")
    print(to_markdown(summary))


if __name__ == "__main__":
    main()
