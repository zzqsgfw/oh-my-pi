---
name: ip-gate-tuning
description: Tune the OMP gate's DNS and purity benchmarks in dry-run, then finish the update session. Use when /ip-gate update asks you to improve cdnping / ip125 / ip.net.coffee / DNS-leak / trace metrics by changing only whitelisted tunables through `omp gate bench` and `omp gate config apply`, and to finish with `omp gate update finish`.
---

# IP gate tuning

You are tuning the local egress gate — the only path provider traffic takes.
Metrics are meaningful only while the gate runs in `dry-run`; in `off` every
check is skipped and every score is zero.

`/ip-gate update` already ensured `dry-run` and created a tuning session. Its
arguments name the gate URL, the live config, the draft file, the session id,
and the one-shot apply token. Use them exactly; never edit the live config.

## Inviolable rules

1. Confirm the mode is `dry-run` (`/ip-gate status` or `omp gate bench --json`).
   If it is `on`, STOP and tell the user to switch to `dry-run` or `off` first.
   Never call `/ip-gate on` or the gate mode admin endpoint directly. The only
   mode action you may take is the finalizer in step 7.
2. Change only paths listed in `tuning.allowedPaths` (default: `dns.servers`,
   `dns.candidates`, `dns.protocol`, `dns.timeoutMs`, `dns.cacheTtlSec`).
3. Never change guardrails: `egress.allowed`, `purity.hardFlags`,
   `purity.maxRisk`, `purity.minTrustScore`, `purity.country`,
   `dns.leak.forbidCountries`, `providers.gated`. Never loosen a threshold or
   delete a hard flag to make a score look better.
4. Never run `/ip-gate on` and never call the gate mode admin endpoint.
5. Never edit the live config file. Write only the draft file and apply it
   with `omp gate config apply --draft <draft> --session-token <token>`.
6. Stay inside the iteration budget (`tuning.maxIterations`); stop early when
   a change does not beat `tuning.minImprovement`.
7. Finish by calling `omp gate update finish --session-token <apply token>` as
   the last command of the tuning turn. The finalizer consumes the session and
   either auto-enables the gate after the same integrity/egress/purity/DNS/trace
   checks as `/ip-gate on`, or leaves it `dry-run` and reports why. If the
   update was started with `--stay-dry-run`, it only finishes the session and
   leaves the gate `dry-run`. Do not call any other mode-changing command.

## Commands

- `omp gate bench --json` — full baseline from the live gate (purity, DNS,
  traces, api.openai.com). Runs checks; never changes forwarding.
- `omp gate bench --config <draft> --shadow` — run the candidate config on an
  isolated shadow gate. Live forwarding must not change.
- `omp gate config apply --draft <draft> --session-token <token>` — validates
  schema + guardrail hashes + the tunable whitelist, backs up the old config,
  and atomically replaces it. The token is consumed for apply and the session
  expires; the finalizer may still consume the same session until it expires.
- `omp gate bench --json` again after apply — the live gate must reload the
  applied config before the final numbers mean anything.
- `omp gate update finish --session-token <token>` — the required finalizer;
  consumes the session, then auto-enables the gate after checks (or stays
  `dry-run` for `--stay-dry-run` or a failed check).

## Benchmarks

- cdnping / ip125: country, classification, risk, native, signals, flags
  (proxy, vpn, tor, abuser, hosting), suspicious.
- ip.net.coffee: trustScore, ASN, ISP, country, residential, datacenter, vpn,
  proxy, tor, abuser, crawler; when it returns 403 for the IP, the collector
  falls back to IPinfo privacy flags (`vpn/proxy/tor/hosting`).
- DNS leak: BrowserLeaks resolver map (primary), with the legacy ip.net.coffee
  probe only as fallback; resolvers, geo(country, isp), hasChinaResolver, ispSet.
- traces: ip, loc, colo, warp, gateway; plus api.openai.com reachability.

Scoring order: guardrails, then problems, risk/trust, DNS leak, trace loc,
latency. DNS changes affect resolution, GeoDNS edges, and leak results — they
never change the IP's inherent reputation. If cdnping / ip125 keep flagging the
IP itself, report "no improvement"; do not touch guardrails or thresholds.

## Workflow

1. Record a baseline with `omp gate bench --json`.
2. Form one hypothesis per iteration (DNS candidate, protocol, timeout, TTL),
   within `tuning.maxIterations`.
3. Edit the draft, test it with `omp gate bench --config <draft> --shadow`,
   and keep the change only when it measurably improves the metrics.
4. Apply the best draft with `omp gate config apply --draft <draft>
   --session-token <token>`.
5. Re-run `omp gate bench --json` to confirm the live gate picked it up.
6. If a candidate never improves, keep the live config and state "no
   improvement" in the report.
7. As the last command, run `omp gate update finish --session-token <token>`.
   Include its result in the report; if auto-on is blocked, report the final
   mode as `dry-run` and the reason.
8. Report the final `omp gate bench --json` results to the user: egress
   IP/loc/colo/warp/gateway, purity sources and flags, DNS resolvers/leak,
   traces, and api.openai.com. Include the applied config paths and final mode.
   Do not report a count of candidate tests; the bench result is the deliverable.

## Report format

```text
mode: on (auto) | dry-run (auto-on blocked: <reason>) | dry-run (--stay-dry-run)
final bench:
  egress: <ip> loc=<loc> colo=<colo> warp=<on/off> gateway=<on/off>
  purity: cdnping=<country/risk/flags> ip125=<country/risk/flags> risk=<trust/risk/flags>
  dns: <resolvers> cn=<yes/no> isps=<isps>
  traces: chatgpt=<loc/colo> claude=<loc/colo> cloudflare=<loc/colo>
  api.openai: ok | fail
applied: <path> = <value> (prev <value>) | unchanged
verdict: improved | no improvement | blocked (<reason>)
```
