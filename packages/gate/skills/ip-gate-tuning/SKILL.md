---
name: ip-gate-tuning
description: Tune the OMP gate's DNS and purity benchmarks in dry-run. Use when /ip-gate update asks you to improve cdnping / ip125 / ip.net.coffee / DNS-leak / trace metrics by changing only whitelisted tunables through `omp gate bench` and `omp gate config apply`.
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
   Never change the mode yourself.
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
7. Finish in `dry-run`. Do not switch modes at the end.

## Commands

- `omp gate bench --json` — full baseline from the live gate (purity, DNS,
  traces, api.openai.com). Runs checks; never changes forwarding.
- `omp gate bench --config <draft> --shadow` — run the candidate config on an
  isolated shadow gate. Live forwarding must not change.
- `omp gate config apply --draft <draft> --session-token <token>` — validates
  schema + guardrail hashes + the tunable whitelist, backs up the old config,
  and atomically replaces it. The token is single-use and expires.
- `omp gate bench --json` again after apply — the live gate must reload the
  applied config before the final numbers mean anything.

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
6. Report baseline vs final metrics, every shadow run, the applied paths, and
   any metric that did not improve.

## Report format

```text
mode: dry-run (unchanged)
baseline: egress=<ip> loc=<loc> trust=<n> risk=<n> dns=<resolvers> api.openai=<ok>
candidate runs: <n>
applied: <path> = <value> (prev <value>)
final: <same fields as baseline>
verdict: improved | no improvement | blocked (<reason>)
```
