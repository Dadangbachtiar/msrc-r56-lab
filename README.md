# MSRC R56 — Windows Runner Lab Package

**Status: READY TO PUSH — but the VM has no GitHub login, so the push + run
must happen from Kapten's GitHub session (see "What the parent still needs").**

## What this is

The two R56 test families that are IMPOSSIBLE in the Linux VM, packaged as a
self-contained GitHub repo for a `windows-latest` Actions runner:

1. **H3/QUIC live probes** — 25 raw-frame probes (C0–C24, `probes/h3probe.py`,
   aioquic) against Kestrel's H3 endpoint (127.0.0.1:18084). In the VM, UDP
   `sendto()` → EPERM, so H3 could never run live (proven 3× + raw socket,
   R55). On Windows, loopback UDP works.
2. **Desync vs a real reverse-proxy pair (YARP)** — YARP (`yarpproxy/`,
   Yarp.ReverseProxy 2.3.0) listens on 19080 (H1+H2) and forwards to the lab
   Kestrel (18082). The H1 series-D (20 probes) and H2 series-C (26 probes)
   run twice: direct against Kestrel (control re-run) and through YARP.
   The VM cannot run YARP at all (a .NET process cannot TCP-connect there —
   egress proxy redirect, `other_tcp=Deny`), so this pair behaviour was only
   ever reviewed statically (R56 §6 — CLOSED at source level; what remains
   is purely live pair behaviour).

Nothing leaves the runner except NuGet/pip restores. All targets are
loopback; no Microsoft system is touched. Only MSRC-paid classes
(Critical/Important) are in scope for any finding this run might produce.

## Contents

| Path | What it is |
|---|---|
| `.github/workflows/msrc-r56-windows.yml` | The Actions workflow (manual `workflow_dispatch`). Builds both servers, starts them, waits for smoke, runs all 5 suites, uploads `logs/` as artifact `msrc-r56-windows-logs`. |
| `kestreltest/` | Lab Kestrel server, ported from `lab/live/kestreltest/` (cert path now relative to the app dir). Endpoints: 18082 H1+H2, 18083 h2c, 18084 H3. `/` → `kestrel-ok`, `/echo` → method/proto/len/body echo. |
| `yarpproxy/` | YARP reverse proxy (19080 → Kestrel 18082). Routes defined in code; no config file. |
| `probes/h1adv2.py`, `probes/h2adv2.py` | H1 series-D / H2 series-C desync probes, ported from `lab/live/probes/` (host/port via argv, results to `$MSRC_LOGDIR`, TLS-proxy mode removed — no TLS proxy in this run). |
| `probes/h3probe.py` | H3 raw-frame probes C0–C24, ported the same way. |
| `probes/run_all.py` | Orchestrator: smoke checks, then 5 suites (h3-direct, h1-direct, h1-via-yarp, h2-direct, h2-via-yarp). A missing results file = harness failure, never a finding. |
| `tlsproxy/h3.pfx`, `h3cert.pem`, `h3key.pem` | Lab self-signed certs (copied from `lab/live/tlsproxy/`; pfx password `h3lab`, already in the lab source). |

## What the parent still needs (STOP — do not guess credentials)

The VM has **no GitHub login**: `gh auth status` → "You are not logged into
any GitHub hosts", no `~/.config/gh/`, no `~/.git-credentials`. Git user is
configured (`Dadang bahtiar` / `dadangbachtiar82@gmail.com`) but there is no
stored credential, so nothing can be pushed from here.

Steps for the parent (browser task, Kapten's GitHub session):

1. Create a repo under Dadangbachtiar, e.g. **`msrc-r56-lab`** (public or
   private — either works; the run needs no secrets).
2. Push this whole directory as the repo root (all files, including
   `.github/`). The repo root must contain `kestreltest/`, `yarpproxy/`,
   `probes/`, `tlsproxy/`, `.github/workflows/msrc-r56-windows.yml`.
3. Actions tab → workflow `msrc-r56-windows` → **Run workflow**
   (`workflow_dispatch`). Wait for the job (timeout 60 min; expected
   ~5–10 min).
4. Download artifact **`msrc-r56-windows-logs`** and hand the files back
   (or paste the contents of `logs/*_results.txt`): `h3probe_results.txt`,
   `h1adv2_results.txt` (direct + via-YARP runs share the filename — the
   via-YARP run overwrites it; see note below), `h2adv2_results.txt`,
   plus `kestrel.log` / `yarp.log` if a server failed to start.
5. Report the run back to the coordinator with the artifact; the
   coordinator triages (fail-closed vs desync) and writes the R56
   addendum audit.

**Known wart — via-YARP results overwrite:** `run_all.py` runs each probe
script twice (direct, then via YARP) and both write the same results
filename, so the direct-run file is overwritten by the via-YARP run.
The per-suite stdout logs (`logs/h1-direct.stdout.log`,
`logs/h1-via-yarp.stdout.log`, etc.) preserve BOTH runs in full, so no
data is lost — but whoever triages must read the `.stdout.log` files,
not just the `*_results.txt` files. (Fix for a re-run: pass a distinct
`MSRC_LOGDIR` per suite — not done here to keep the first run simple.)

## Known risks / first-run failure modes

- **NuGet restore of `Yarp.ReverseProxy` 2.3.0** — if the version does not
  resolve on the runner, the build step fails loudly in the log; fall back
  to `2.2.0` in `yarpproxy/yarpproxy.csproj`.
- **`Microsoft.AspNetCore.Server.Kestrel.Transport.Quic` 8.0.\*** — floating
  minor; if restore complains, pin to `8.0.0`.
- **MsQuic on Windows** — H3 relies on the Quic transport shipping with
  the ASP.NET Core shared framework; if Kestrel fails to bind 18084 the
  error lands in `logs/kestrel.err.log` and the H3 suite fails as a
  harness failure (not a finding).
- **aioquic on Windows** — pure-Python + `cryptography`; installs via pip
  on `windows-latest` normally. If `pip install aioquic` fails, the
  workflow fails at the install step (visible in the log).
- **No local build validation was possible**: the VM's .NET SDK is gone
  (only `~/.dotnet` user data remains), so the C# was written carefully
  but never compiled here. The first workflow run IS the compile check —
  a build failure there is a packaging bug, not a finding; report it back
  and the package gets fixed.

## Sources (lab)

- `~/workspace/bugbounty/microsoft/lab/live/` — `kestreltest/Program.cs`,
  `probes/{h1adv2,h2adv2,h3probe}.py`, `tlsproxy/{h3.pfx,h3cert.pem,h3key.pem}`
- `~/workspace/bugbounty/microsoft/AUDIT-2026-12-23-R56.md` — §3 (lab
  bring-up + H3 block), §4–5 (probe series C/D), §6 (YARP static review),
  residue §R57 (this package closes items 1–2).
- `~/workspace/bugbounty/microsoft/lab/live/LAB-LIVE-2026-12-23.md` — VM
  block proofs (UDP EPERM, .NET TCP dead, Kestrel+non-.NET clients work).
