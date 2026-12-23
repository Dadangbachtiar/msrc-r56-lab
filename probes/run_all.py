"""MSRC R56 Windows-runner orchestrator.
Runs, in order, against the lab servers started by the workflow:
  1. smoke:  GET / on Kestrel direct (18082) and via YARP (19080) -> 'kestrel-ok'
  2. H3 live probes (h3probe.py, C0-C24) against Kestrel 18084 (QUIC works on
     Windows; it is EPERM-blocked in the Linux VM)
  3. H1 series-D probes (h1adv2.py) direct (18082) — control re-run
  4. H1 series-D probes via YARP (19080) — YARP H1 parse/normalize behaviour
  5. H2 series-C probes (h2adv2.py) direct (18083) — control re-run
  6. H2 series-C probes via YARP (19080) — H2->H1 downgrade framing
Each suite writes its results file into $MSRC_LOGDIR (default logs/) and its
stdout is tee'd to logs/<suite>.stdout.log. A suite that produces no results
file is a HARNESS failure (exit non-zero); probe verdicts (fail-closed vs
desync) are judged by a human from the logs afterwards — this script never
declares a finding by itself.
Usage:  python probes/run_all.py   (from the repo root; env MSRC_LOGDIR=logs)
"""
import os, shutil, ssl, subprocess, sys, urllib.request

LOGDIR = os.environ.get('MSRC_LOGDIR', 'logs')
os.makedirs(LOGDIR, exist_ok=True)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def smoke(url, https=False):
    try:
        ctx = ssl._create_unverified_context() if https else None
        with urllib.request.urlopen(url, timeout=5, context=ctx) as r:
            body = r.read().decode('utf-8', 'replace')
        ok = 'kestrel-ok' in body
        print(f"SMOKE {url}: {'OK' if ok else 'UNEXPECTED BODY: ' + body!r}", flush=True)
        return ok
    except Exception as e:
        print(f"SMOKE {url}: FAIL {type(e).__name__}: {e}", flush=True)
        return False

def run_suite(name, script, host, port, results_file, extra_args=()):
    out_log = os.path.join(LOGDIR, name + '.stdout.log')
    print(f"\n===== SUITE {name}: {script} {host}:{port} =====", flush=True)
    env = dict(os.environ, MSRC_LOGDIR=LOGDIR)
    with open(out_log, 'w', encoding='utf-8') as lf:
        p = subprocess.run(
            [sys.executable, os.path.join(ROOT, 'probes', script), host, str(port)] + list(extra_args),
            env=env, stdout=lf, stderr=subprocess.STDOUT, text=True)
    print(f"SUITE {name}: exit={p.returncode} stdout->{out_log}", flush=True)
    rf = os.path.join(LOGDIR, results_file)
    if not os.path.exists(rf):
        print(f"SUITE {name}: HARNESS FAILURE — no results file {rf}", flush=True)
        return False
    n = sum(1 for _ in open(rf, encoding='utf-8', errors='replace'))
    print(f"SUITE {name}: results file OK ({n} lines)", flush=True)
    # Preserve this suite's results under its own name: the via-yarp suites
    # write the same filename as the direct suites and would overwrite them.
    shutil.copy(rf, os.path.join(LOGDIR, name + '.results.txt'))
    return True

def main():
    ok = True
    ok &= smoke('http://127.0.0.1:18082/')
    ok &= smoke('http://127.0.0.1:19080/')
    ok &= smoke('https://127.0.0.1:19443/', https=True)
    if not ok:
        print("ABORT: smoke check failed — servers not up", flush=True)
        return 2
    ok &= run_suite('h3-direct', 'h3probe.py', '127.0.0.1', 18084, 'h3probe_results.txt')
    ok &= run_suite('h3-control', 'h3control.py', '127.0.0.1', 18084, 'h3control_results.txt')
    ok &= run_suite('h1-direct', 'h1adv2.py', '127.0.0.1', 18082, 'h1adv2_results.txt')
    ok &= run_suite('h1-via-yarp', 'h1adv2.py', '127.0.0.1', 19080, 'h1adv2_results.txt')
    ok &= run_suite('h2-direct', 'h2adv2.py', '127.0.0.1', 18083, 'h2adv2_results.txt')
    ok &= run_suite('h2-via-yarp', 'h2adv2.py', '127.0.0.1', 19443, 'h2adv2_results.txt', ('tls',))
    print("\nALL SUITES DONE — harness OK" if ok else "\nDONE WITH HARNESS FAILURES — see above", flush=True)
    return 0 if ok else 1

if __name__ == '__main__':
    sys.exit(main())
