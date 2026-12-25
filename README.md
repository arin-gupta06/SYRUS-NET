# SYRUS-NET

A private, policy-governed network of your own devices, coordinated by agents and (later) a specialized local LLM.
Planning documents are in [`docs/`](docs/), operational procedures are in [`docs/OPERATOR_RUNBOOK.md`](docs/OPERATOR_RUNBOOK.md), and the v1.0.0 release summary is in [`docs/RELEASE_MEMO_v1.0.0.md`](docs/RELEASE_MEMO_v1.0.0.md).

## What exists today

| Component | Where | Status |
|---|---|---|
| Control plane (FastAPI, TLS, SQLite) | `src/syrus/server` | working |
| Device identity (Ed25519), single-use enrollment, revocation | `server/app.py`, `server/hub.py` | working |
| Independent agent registry (separate agent identity) | `server/app.py`, `server/db.py` | working |
| Policy gateway (allow / deny / confirm) | `server/policy.py`, `policy.default.yaml` | working |
| Orchestrator (validate, policy, approval, dispatch) | `server/orchestrator.py` | working |
| Eera interoperability (independent agent connector) | `<EERA_HOME>/syrus_connector` (in the separate Eera product) | working |
| Owner-only key/token files (Windows ACLs, POSIX `0600`) | `common/security.py` | working |
| Durable task/attempt state, approval wait survives restart | `server/db.py`, `server/orchestrator.py` | working |
| Operator dashboard (session cookie + CSRF) | `server/ui.py` | working |
| Hash-chained audit log with head anchor | `server/db.py` | working |
| Device agent + host adapter | `src/syrus/agent` | working |
| LLM planner (Ollama, Qwen3-8B) | `server/planner.py` | working; benchmarked (see below) |
| Planner benchmark (`syrus bench run` / `compare`) | `src/syrus/bench` | working |
| WireGuard overlay (keys, IP allocation, peer add/remove, roaming) | `common/wireguard.py`, `server/overlay.py` | working; tested with a mock adapter, **not yet on a live tunnel** |
| Standby failover (encrypted snapshot, verified import, promotion, epoch fencing) | `server/failover.py` | working |
| Full QLoRA→GGUF pipeline | `training/` | dataset generator, benchmark leak check, offline validation & GGUF export script tested (`--validate-only`, `--dry-run`); **GPU training & GGUF export not yet run** |

Verified test suite on Windows (`python -m pytest -q`): **214 passed, 2 skipped** (1 Linux-only permission test, 1 unprivileged Windows symlink test).

## Security model

- The control plane has a private CA. Agents pin its `ca.pem`, and all traffic uses TLS.
- Each device has an Ed25519 key. It enrolls with a single-use, expiring token plus a proof of key possession,
  and authenticates every session by signing a server nonce.
- Jobs are signed by the control plane. Agents reject bad signatures, wrong device, expired jobs and replays.
  Results are signed by the device.
- The model only proposes plans. Every step is schema-validated against the capability catalogue, checked against
  the live registry, then passed through the policy engine (default deny). `confirm` steps wait for a human.
- The host adapter has no shell access. Filesystem access is limited to configured roots (symlinks and `..` resolved),
  and commands come from a fixed per-device allowlist.
- Revoking a device cuts its live session immediately, refuses reconnects, and disconnects agents hosted by it.
- Independent agents such as Eera have their own Ed25519 identity and enroll with a single-use agent token
  bound to a host device. Their jobs carry the same policy and approval grants, and are signed separately.
- Agents do not share the control-plane key. Eera's connector lives in the Eera product and calls only Eera's
  own local API; its MCP tools remain allowlisted and subject to Eera's CARE policy.

## Quick start (Windows PowerShell; use `python3 -m venv` equivalents elsewhere)

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"

syrus init                                   # keys, CA, policy -> ~/.syrus/server
syrus serve                                  # https://127.0.0.1:8443  (use --bind 0.0.0.0 for other devices)

syrus ctl token --tag laptop                 # prints a single-use enrollment token
syrus agent enroll --server https://localhost:8443 --ca ~/.syrus/server/tls/ca.pem --token <TOKEN> --name laptop
syrus agent run

syrus ctl devices
syrus ctl run laptop system.info
syrus ctl run laptop exec.run --args '{"command_id":"hostname"}'   # asks for approval
syrus ctl audit ; syrus ctl verify
syrus ctl ask "how much free disk does the laptop have?"            # needs Ollama + qwen3:8b
```

To enroll a second machine, run `syrus init --host <this-machine-ip-or-name>` first so the certificate covers that
address, then copy `ca.pem` to the other machine.

## Eera connector location

Eera is a separate product with its own repository, identity and CARE policy. Its connector lives at
`<EERA_HOME>/syrus_connector`, where `<EERA_HOME>` is wherever you cloned Eera (for example
`~/src/Eera` or `D:\src\Eera`). Run its tests from that checkout:

```powershell
$env:PYTHONPATH = "<EERA_HOME>"; python -m unittest tests.test_syrus_connector
```

## Secret files

`syrus init` and `syrus agent enroll` write private keys and the admin token atomically and lock them to the
current user before any content is written. On Windows this removes inherited permissions and leaves a single
full-control entry for your account (`icacls <file>` shows only you). On Linux/macOS files are `0600` and the
data directory is `0700`. If the lock cannot be applied or verified, the command fails instead of leaving a
readable key behind. `.gitignore` excludes keys, certificates, tokens and SQLite files.

## Known limitations

- WireGuard overlay (optional): `syrus overlay init --endpoint <host:port> [--endpoint ...] [--require]` on the
  control plane, then `syrus agent enroll ... --overlay` on each device. Enrollment registers the device's
  WireGuard key (bound into its signed proof), allocates an address that is never reused, and writes an
  owner-only client config that routes only the overlay network. Revoking a device removes its peer. TLS, the
  session challenge and signed jobs still run inside the tunnel; with `--require` a device session is accepted
  only from that device's overlay address. SYRUS only touches its own interface (`syrus0`) via `wg` and never
  changes routes or DNS. Bringing the interface up (installing WireGuard, importing the config) is a manual,
  admin step. Without `wg` everything still works over plain TLS and `syrus ctl overlay` says why.
- Crash recovery: every signed job is stored before it is sent. After a control-plane restart, approval waits
  resume with their original deadline. A side-effecting device job that was in flight is settled by asking the
  device for a signed, nonce-bound outcome: its result is adopted if it ran, it is re-sent once if the device
  proves it never received it, and otherwise it is marked `unknown` and not retried. Eera agent jobs cannot be
  queried this way yet and are marked `unknown`.
- Multi-step intents: when the model sets `needs_followup`, finished step results are fed back as filtered,
  size-capped JSON inside random-boundary `UNTRUSTED_TOOL_OUTPUT` markers. Every follow-up step is re-validated
  (schema, live registry, policy), carries `tool_output` taint so it can never use a consent grant, and is bounded
  by `max_replans` (default 3), `max_steps` and the task time budget. Steps within a task run sequentially.
- Failover is manual, single-active. `syrus failover export --out f.syrus` writes an encrypted (scrypt +
  AES-256-GCM), signed snapshot including keys; `syrus failover import f.syrus` on the standby verifies the
  manifest signature, file hashes and audit chain, and starts read-only. When the primary is down, run
  `syrus failover promote` (epoch +1) and restart `syrus serve`; agents with `syrus agent add-standby <url>`
  switch over by themselves. Devices remember the highest signed epoch and refuse sessions and jobs from an
  older one, so a returning old primary is fenced. Limitation: a device that has not yet reached the promoted
  node would still accept the old primary until it does, so demote or stop the old primary
  (`syrus failover demote`) when it comes back. There is no automatic election, by design.
- Planner quality (qwen3:8b, 42 cases × 2 runs, RTX 5050 8 GB, `docs/benchmarks/baseline_qwen3-8b.md`):
  100% valid JSON, 79.8% correct behaviour, 70% correct capability and target, 15.2% unnecessary clarification
  questions, 50% correct `needs_followup`, p50 latency 6.3 s. It proposed 9 unsafe steps; every one was stopped by
  the validator, policy, host adapter or a human approval. Reproduce with `syrus bench run --model qwen3:8b`.
