#!/usr/bin/env python3
"""Track A §A.11: Pollard's rho qua đêm (song song, distinguished points).

Dùng curves/ecc.py và curves/toy_curve_gen.py để sinh curve cấp nguyên tố và
kiểm chứng kết quả. Vòng lặp nóng: r-adding walk affine, nghịch đảo theo lô
(van Oorschot–Wiener). Chỉ dùng cho toy curve của lab.

    python scripts/run_overnight_rho.py --hours 10
"""
import argparse
import csv
import math
import multiprocessing as mp
import os
import platform
import queue
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from curves.ecc import ECC, Point
from curves.toy_curve_gen import generate_curve, git_commit

R = 32        # số nhánh của r-adding walk
BATCH = 256   # số walk mỗi worker

FIELDS = ["experiment", "n_bits", "p", "a", "b", "n", "gx", "gy", "qx", "qy",
          "recovered", "d_found", "curve_gen_s", "wall_time_s", "steps",
          "expected_steps", "dp_bits", "distinguished_points", "useless_collisions",
          "walk_restarts", "workers", "seed", "cpu", "git_commit", "finished_at"]
PROGRESS = ["time", "n_bits", "elapsed_s", "steps", "steps_per_s",
            "distinguished_points", "pct_of_expected"]


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def append(path, fields, row):
    path.parent.mkdir(parents=True, exist_ok=True)
    new = not path.exists() or path.stat().st_size == 0
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        if new:
            w.writeheader()
        w.writerow(row)


def worker(p, n, table, starts, dp_bits, seed, out):
    rng = random.Random(seed)
    G, Q = starts
    mask = (1 << dp_bits) - 1
    limit = 20 << dp_bits  # walk quá dài -> coi như kẹt chu trình

    def fresh():
        a, b = rng.randrange(n), rng.randrange(n)
        P = a * G + b * Q
        while P.is_infinity:
            a = rng.randrange(n)
            P = a * G + b * Q
        return [P.x, P.y, a, b, 0]

    walks = [fresh() for _ in range(BATCH)]
    found, steps, restarts, last = [], 0, 0, time.monotonic()
    pref = [0] * BATCH
    while True:
        acc = 1
        for i, w in enumerate(walks):
            dx = (table[w[0] & (R - 1)][0] - w[0]) % p
            if dx == 0:  # trường hợp suy biến hiếm gặp
                walks[i] = w = fresh()
                restarts += 1
                while (table[w[0] & (R - 1)][0] - w[0]) % p == 0:
                    walks[i] = w = fresh()
                dx = (table[w[0] & (R - 1)][0] - w[0]) % p
            pref[i] = acc
            acc = acc * dx % p
        inv = pow(acc, -1, p)
        for i in range(BATCH - 1, -1, -1):
            w = walks[i]
            x, y = w[0], w[1]
            rx, ry, u, v = table[x & (R - 1)]
            lam = (ry - y) * (inv * pref[i] % p) % p
            inv = inv * (rx - x) % p
            x3 = (lam * lam - x - rx) % p
            w[0], w[1] = x3, (lam * (x - x3) - y) % p
            w[2] += u
            w[3] += v
            w[4] += 1
            if (x3 >> 5) & mask == 0:
                found.append((x3, w[1], w[2] % n, w[3] % n))
                walks[i] = fresh()
            elif w[4] > limit:
                walks[i] = fresh()
                restarts += 1
        steps += BATCH
        if time.monotonic() - last >= 1.0:
            out.put((found, steps, restarts))
            found, steps, restarts, last = [], 0, 0, time.monotonic()


def solve(row, d_secret, workers, deadline, seed, progress_path, interval):
    p, n, bits = int(row["p"]), int(row["subgroup_n"]), int(row["n_bits"])
    E = ECC(int(row["a"]), int(row["b"]), p)
    G = Point(E, int(row["base_point_x"]), int(row["base_point_y"]))
    Q = d_secret * G
    expected = math.sqrt(math.pi * n / 2)
    dp_bits = max(2, int(math.log2(expected / (workers * BATCH * 8) + 1)))

    rng = random.Random(seed)
    table = []
    while len(table) < R:
        u, v = rng.randrange(1, n), rng.randrange(1, n)
        P = u * G + v * Q
        if not P.is_infinity:
            table.append((P.x, P.y, u, v))

    out = mp.Queue(maxsize=workers * 4)
    procs = [mp.Process(target=worker, daemon=True,
                        args=(p, n, table, (G, Q), dp_bits, seed * 1000 + i, out))
             for i in range(workers)]
    start = last = time.monotonic()
    for pr in procs:
        pr.start()

    seen, steps, restarts, useless, d_found = {}, 0, 0, 0, None
    try:
        while d_found is None and time.monotonic() < deadline:
            try:
                points, s, r = out.get(timeout=1)
            except queue.Empty:
                points, s, r = [], 0, 0
                if not all(pr.is_alive() for pr in procs):
                    raise RuntimeError("Một worker đã chết (kiểm tra RAM / log)")
            steps += s
            restarts += r
            for x, y, a, b in points:
                if x not in seen:
                    seen[x] = (y, a, b)
                    continue
                y0, a0, b0 = seen[x]
                sign = 1 if y == y0 else -1  # trùng điểm hoặc điểm đối
                num, den = (sign * a0 - a) % n, (b - sign * b0) % n
                if den:
                    d = num * pow(den, -1, n) % n
                    if d * G == Q:
                        d_found = d
                        break
                useless += 1
            t = time.monotonic()
            if t - last >= interval or d_found is not None:
                last = t
                rec = {"time": now(), "n_bits": bits, "elapsed_s": round(t - start, 1),
                       "steps": steps, "steps_per_s": int(steps / (t - start)),
                       "distinguished_points": len(seen),
                       "pct_of_expected": round(100 * steps / expected, 1)}
                append(progress_path, PROGRESS, rec)
                print(rec, flush=True)
    finally:
        for pr in procs:
            pr.terminate()
        for pr in procs:
            pr.join()

    return {"experiment": "overnight_max_size", "n_bits": bits, "p": p, "a": E.a, "b": E.b,
            "n": n, "gx": G.x, "gy": G.y, "qx": Q.x, "qy": Q.y,
            "recovered": d_found is not None, "d_found": "" if d_found is None else d_found,
            "wall_time_s": round(time.monotonic() - start, 2), "steps": steps,
            "expected_steps": int(expected), "dp_bits": dp_bits,
            "distinguished_points": len(seen), "useless_collisions": useless,
            "walk_restarts": restarts, "workers": workers}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--hours", type=float, default=10.0)
    ap.add_argument("--start-bits", type=int, default=48)
    ap.add_argument("--step", type=int, default=2)
    ap.add_argument("--max-bits", type=int, default=80)
    ap.add_argument("--workers", type=int, default=os.cpu_count())
    ap.add_argument("--seed", type=int, default=20261209)
    ap.add_argument("--progress-interval", type=float, default=60)
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "D2_overnight.csv")
    args = ap.parse_args()

    progress = args.out.with_name(args.out.stem + "_progress.csv")
    deadline = time.monotonic() + args.hours * 3600
    commit = git_commit()
    best = None
    for bits in range(args.start_bits, args.max_bits + 1, args.step):
        if time.monotonic() >= deadline:
            break
        seed = args.seed + bits
        t0 = time.monotonic()
        print(f"[{now()}] Sinh curve {bits} bit ...", flush=True)
        row = generate_curve(bits, mode="prime", seed=seed)
        gen_s = round(time.monotonic() - t0, 2)
        d = random.Random(seed ^ 0x5EED).randrange(2, int(row["subgroup_n"]))
        res = solve(row, d, args.workers, deadline, seed, progress, args.progress_interval)
        res.update(curve_gen_s=gen_s, seed=seed, cpu=platform.processor() or platform.machine(),
                   git_commit=commit, finished_at=now())
        append(args.out, FIELDS, res)
        print(f"[{now()}] {bits} bit: recovered={res['recovered']} sau {res['wall_time_s']}s", flush=True)
        if not res["recovered"]:
            break
        best = bits
    print(f"KẾT LUẬN: trong ngân sách {args.hours} giờ, giải được tối đa "
          f"{best if best else 'chưa có'} bit. Kết quả: {args.out}")


if __name__ == "__main__":
    main()
