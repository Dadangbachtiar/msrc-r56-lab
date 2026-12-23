#!/usr/bin/env python3
"""V-3D / V-2DArray DIFFERENTIAL live test — Chrome vs Edge, Windows runner.

Purpose: decide whether the parked ANGLE desync candidates (V-3D +
V-2DArray, MSRC hunt "CVE-2026-148093 similar", W2 report §3) reproduce
live in Chrome/Edge 159+ on a real Windows box with D3D11 (WARP).

What it does (loopback only, nothing leaves the runner except the
preinstalled browsers themselves):
  1. Serves the PoC pages from 127.0.0.1:18090 (python http.server).
  2. Runs the SAME PoC in Chrome and in Edge, each with a FRESH profile:
       - mozilla-poc.html          (V-3D, verbatim Mozilla PoC, Bugzilla 2058066)
       - mozilla-poc-2darray.html  (V-2DArray variant, same desync shape)
     Browsers run headless with ANGLE forced to D3D11
     (--use-gl=angle --use-angle=d3d11 --ignore-gpu-blocklist).
  3. Captures each browser's stderr (Chrome logs console.error lines as
     INFO:CONSOLE "TESTLOG ..." there) and looks for:
       - the desync oracle: "desync err=502" (GL_INVALID_OPERATION) with
         the context still alive (isContextLost()=false), and
       - GPU-process crash markers ("GPU process exited unexpectedly",
         EXCEPTION_ACCESS_VIOLATION, renderer/GPU crash lines).
  4. Writes logs/v3d_results.json + logs/v3d_summary.txt.

Verdict framework (final verdict is the coordinator's, from the raw logs):
  - BOTH browsers crash the GPU process  -> variant LIVE, Chrome-shared
    -> MSRC-DEAD (route is Chrome VRP, never file to MSRC).
  - ONLY Edge crashes                    -> Edge-unique -> ESCALATE at once.
  - NEITHER crashes                      -> V-3D DEAD per this run's criteria
    (desync did not occur in the release build / WARP closes it / the PoC
    did not reach the sink). NOTE: a release-build non-crash does not prove
    the desync itself absent — the TESTLOG oracle lines are recorded
    verbatim so the coordinator can see whether "desync err=502" appeared.

Exit code: 0 when all four runs executed (even if a browser is missing or
a run crashes — those are RESULTS, recorded in the JSON). Non-zero only
on harness failure (HTTP server / smoke check failed).
"""

import functools
import http.server
import json
import os
import re
import socketserver
import subprocess
import sys
import threading
import time
import urllib.request

POC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "v3d-poc")
LOGDIR = os.environ.get("V3D_LOGDIR", "logs")
HTTP_PORT = int(os.environ.get("V3D_HTTP_PORT", "18090"))
RUN_TIMEOUT_S = 120          # max seconds to wait per browser run
SETTLE_AFTER_SURVIVED_S = 10  # wait after "survived" for a late GPU crash

CHROME_PATHS = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
]
EDGE_PATHS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]

# Regexes over the browser stderr log. Each match is recorded verbatim in
# the JSON (crash_markers) so triage can judge, not just a boolean.
CRASH_PATTERNS = [
    re.compile(r"GPU process exited unexpectedly", re.I),
    re.compile(r"gpu_process_host.*(?:crashed|exited|terminated)", re.I),
    re.compile(r"EXCEPTION_ACCESS_VIOLATION", re.I),
    re.compile(r"Render process (?:gone|crashed|terminated)", re.I),
    re.compile(r"renderer process.*crash", re.I),
    re.compile(r"GPU process.*crash", re.I),
    re.compile(r"FATAL:.*gpu", re.I),
    re.compile(r"Check failed.*gpu", re.I),
    re.compile(r"Aw, Snap", re.I),
]
BACKEND_TOKENS = ["D3D11", "WARP", "SwiftShader", "ANGLE", "GL_RENDERER",
                  "Direct3D", "Vulkan"]
TESTLOG_RE = re.compile(r'TESTLOG ([^"]*)')
ERRVAL_RE = re.compile(r"(setup|desync|copy) err=([0-9a-fA-F]+)")
LOST_RE = re.compile(r"lost after (\w+)=(true|false)")


def find_browser(paths):
    for p in paths:
        if os.path.exists(p):
            return p
    return None


def browser_version(exe):
    try:
        out = subprocess.run([exe, "--version"], capture_output=True,
                             text=True, timeout=30)
        return (out.stdout or out.stderr or "").strip()
    except Exception as e:  # noqa: BLE001 - version is best-effort
        return f"unknown ({e})"


def read_text(path):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def parse_stderr(text):
    """Parse one browser stderr log into the oracle fields."""
    testlogs = TESTLOG_RE.findall(text)
    errs = dict(ERRVAL_RE.findall(text))
    lost = dict(LOST_RE.findall(text))
    markers = sorted({m.group(0) for pat in CRASH_PATTERNS
                      for m in pat.finditer(text)})
    backend = sorted({t for t in BACKEND_TOKENS if t in text})
    return {
        "testlogs": testlogs,
        "desync_err": errs.get("desync"),
        "setup_err": errs.get("setup"),
        "copy_err": errs.get("copy"),
        "lost": lost,
        "survived": any(t.strip() == "survived" for t in testlogs),
        "exception": next((t for t in testlogs if t.startswith("EXC ")), None),
        "gpu_crash": bool(markers),
        "crash_markers": markers,
        "backend_tokens": backend,
    }


def launch(exe, url, profile, stderr_path, headless_new=True):
    args = [exe,
            "--headless=new" if headless_new else "--headless",
            "--no-first-run", "--no-default-browser-check",
            "--disable-extensions",
            "--use-gl=angle", "--use-angle=d3d11",
            "--ignore-gpu-blocklist",
            "--enable-logging=stderr", "--v=0",
            f"--user-data-dir={profile}",
            "--window-size=800,600",
            url]
    err = open(stderr_path, "wb")
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=err)
    return proc, err


def run_one(name, exe, version, poc_file, tag):
    """Run one browser x one PoC. Returns a result dict."""
    url = f"http://127.0.0.1:{HTTP_PORT}/{poc_file}"
    profile = os.path.join(LOGDIR, "profiles", tag)
    stderr_path = os.path.join(LOGDIR, f"{tag}.stderr.log")
    result = {"browser": name, "version": version, "poc": poc_file,
              "tag": tag, "stderr": stderr_path.replace("\\", "/"),
              "ran": False, "headless_mode": "new"}
    if not exe:
        result["error"] = "browser executable not found on this runner"
        return result

    proc, err_fh = launch(exe, url, profile, stderr_path, headless_new=True)
    result["ran"] = True
    deadline = time.time() + RUN_TIMEOUT_S
    finished = False
    while time.time() < deadline:
        if proc.poll() is not None:
            break  # browser process itself exited
        parsed = parse_stderr(read_text(stderr_path))
        if parsed["survived"] or parsed["exception"]:
            finished = True
            break
        time.sleep(2)
    if finished:
        # Let a late GPU-process crash surface after finish().
        time.sleep(SETTLE_AFTER_SURVIVED_S)
    elif proc.poll() is None and not parse_stderr(read_text(stderr_path))["testlogs"]:
        # Browser up but the page never logged anything: maybe headless=new
        # is unsupported here — one retry with old headless.
        try:
            proc.terminate()
            proc.wait(timeout=15)
        except Exception:  # noqa: BLE001
            proc.kill()
        err_fh.close()
        result["headless_mode"] = "old (retry after new produced no output)"
        proc, err_fh = launch(exe, url, profile, stderr_path,
                              headless_new=False)
        deadline = time.time() + RUN_TIMEOUT_S
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            parsed = parse_stderr(read_text(stderr_path))
            if parsed["survived"] or parsed["exception"]:
                time.sleep(SETTLE_AFTER_SURVIVED_S)
                break
            time.sleep(2)
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
    finally:
        err_fh.close()
    result["browser_exited"] = proc.poll() is not None
    result["returncode"] = proc.poll()
    result.update(parse_stderr(read_text(stderr_path)))
    return result


def start_http_server():
    handler = functools.partial(http.server.SimpleHTTPRequestHandler,
                                directory=POC_DIR)
    httpd = socketserver.ThreadingTCPServer(("127.0.0.1", HTTP_PORT), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


def smoke_check(poc_file):
    url = f"http://127.0.0.1:{HTTP_PORT}/{poc_file}"
    for _ in range(30):
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                if resp.status == 200 and len(resp.read()) > 500:
                    return True
        except Exception:  # noqa: BLE001 - retry loop
            time.sleep(1)
    return False


def main():
    os.makedirs(LOGDIR, exist_ok=True)
    os.makedirs(os.path.join(LOGDIR, "profiles"), exist_ok=True)
    httpd = start_http_server()
    try:
        for poc in ("mozilla-poc.html", "mozilla-poc-2darray.html"):
            if not smoke_check(poc):
                print(f"HARNESS FAILURE: cannot serve {poc} on "
                      f"127.0.0.1:{HTTP_PORT}", flush=True)
                return 2
        print("smoke OK: both PoC pages served from 127.0.0.1:"
              f"{HTTP_PORT}", flush=True)

        chrome = find_browser(CHROME_PATHS)
        edge = find_browser(EDGE_PATHS)
        chrome_ver = browser_version(chrome) if chrome else "not found"
        edge_ver = browser_version(edge) if edge else "not found"
        print(f"Chrome: {chrome or 'NOT FOUND'} [{chrome_ver}]", flush=True)
        print(f"Edge:   {edge or 'NOT FOUND'} [{edge_ver}]", flush=True)

        results = []
        plan = [
            ("chrome", chrome, chrome_ver, "mozilla-poc.html", "chrome-3d"),
            ("edge", edge, edge_ver, "mozilla-poc.html", "edge-3d"),
            ("chrome", chrome, chrome_ver, "mozilla-poc-2darray.html",
             "chrome-2darray"),
            ("edge", edge, edge_ver, "mozilla-poc-2darray.html",
             "edge-2darray"),
        ]
        for name, exe, ver, poc, tag in plan:
            print(f"--- run {tag} ({name} {ver} x {poc}) ---", flush=True)
            res = run_one(name, exe, ver, poc, tag)
            results.append(res)
            print(f"    survived={res.get('survived')} "
                  f"desync_err={res.get('desync_err')} "
                  f"copy_err={res.get('copy_err')} "
                  f"gpu_crash={res.get('gpu_crash')} "
                  f"browser_exited={res.get('browser_exited')} "
                  f"rc={res.get('returncode')}", flush=True)

        summary = {"chrome_version": chrome_ver, "edge_version": edge_ver,
                   "results": results}
        with open(os.path.join(LOGDIR, "v3d_results.json"), "w") as f:
            json.dump(summary, f, indent=2)

        lines = ["V-3D / V-2DArray differential live test — summary",
                 f"Chrome: {chrome_ver}",
                 f"Edge:   {edge_ver}", ""]
        by_poc = {}
        for r in results:
            by_poc.setdefault(r["poc"], {})[r["browser"]] = r
        for poc, browsers in by_poc.items():
            c = browsers.get("chrome", {})
            e = browsers.get("edge", {})
            lines.append(f"== {poc} ==")
            for label, r in (("Chrome", c), ("Edge", e)):
                lines.append(
                    f"  {label}: ran={r.get('ran')} "
                    f"survived={r.get('survived')} "
                    f"desync_err={r.get('desync_err')} "
                    f"copy_err={r.get('copy_err')} "
                    f"lost={r.get('lost')} "
                    f"gpu_crash={r.get('gpu_crash')} "
                    f"browser_exited={r.get('browser_exited')} "
                    f"rc={r.get('returncode')} "
                    f"backend={r.get('backend_tokens')}")
                if r.get("crash_markers"):
                    for m in r["crash_markers"]:
                        lines.append(f"      CRASH-MARKER: {m}")
                if r.get("exception"):
                    lines.append(f"      EXCEPTION: {r['exception']}")
                if r.get("error"):
                    lines.append(f"      ERROR: {r['error']}")
            cc, ec = bool(c.get("gpu_crash")), bool(e.get("gpu_crash"))
            if cc and ec:
                verdict = ("PRELIMINARY: BOTH crashed -> variant LIVE, "
                           "Chrome-shared -> MSRC-DEAD (Chrome VRP route)")
            elif ec and not cc:
                verdict = ("PRELIMINARY: EDGE-ONLY crash -> Edge-unique -> "
                           "ESCALATE AT ONCE")
            elif cc and not ec:
                verdict = ("PRELIMINARY: CHROME-ONLY crash -> Chrome-side, "
                           "MSRC-DEAD")
            else:
                verdict = ("PRELIMINARY: NO crash in either browser -> "
                           "V-3D DEAD per this run's criteria (see the "
                           "desync oracle lines above: desync err=502 with "
                           "context alive = desync happened even without a "
                           "crash — final verdict is the coordinator's)")
            lines.append(f"  {verdict}")
            lines.append("")
        with open(os.path.join(LOGDIR, "v3d_summary.txt"), "w") as f:
            f.write("\n".join(lines))
        print("\n".join(lines), flush=True)
        return 0
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    sys.exit(main())
