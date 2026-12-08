import sys, time
from pathlib import Path


def run(spec, algo, k_secret, conn, mem_bytes):
    try:
        here = Path(__file__).resolve().parent
        for p in (str(here.parent), str(here)):
            if p not in sys.path:
                sys.path.insert(0, p)
        try:               # giới hạn RAM bằng rlimit nếu hệ điều hành hỗ trợ (Linux)
            import resource
            with open('/proc/self/statm') as f:
                base = int(f.read().split()[0]) * resource.getpagesize()
            resource.setrlimit(resource.RLIMIT_AS, (base + mem_bytes, base + mem_bytes))
        except Exception:
            pass
        from curves.ecc import ECC, Point
        from curves.exhaustive_search import exhaustive_search
        from curves.bsgs import BSGS_ECC
        from curves.pollard_rho import Pollard_Rho_ECC
        from curves.pohlig_hellman import pohlig_hellman_ecc

        curve = ECC(spec['a'], spec['b'], spec['p'])
        if not spec['openssl']:
            curve._openssl_curve = None
        G = Point(curve, spec['gx'], spec['gy'])
        A = k_secret * G
        n = spec['n']
        fns = {
            'Exhaustive_Search': lambda: exhaustive_search(A, G, n),
            'BSGS': lambda: BSGS_ECC(A, G),
            'Pollard_Rho': lambda: Pollard_Rho_ECC(A, G),
            'Pohlig_Hellman': lambda: pohlig_hellman_ecc(A, G),
        }
        t0 = time.perf_counter()
        res = fns[algo]()
        conn.send(('RETURNED', res, time.perf_counter() - t0))
    except MemoryError:
        conn.send(('MEMORY_LIMIT', None, None))
    except Exception as exc:
        conn.send(('ERROR', repr(exc)[:80], None))
    finally:
        conn.close()
