# SYRUS-NET

A private, policy-governed network of your own devices, coordinated by agents and (later) a specialized local LLM.
Planning documents are in [`docs/`](docs/).

## What exists today

| Component | Where | Status |
|---|---|---|
| Control plane (FastAPI, TLS, SQLite) | `src/syrus/server` | working |
| Device identity (Ed25519), single-use enrollment, revocation | `server/app.py`, `server/hub.py` | working |
| Independent agent registry (separate agent identity) | `server/app.py`, `server/db.py` | working |
| Policy gateway (allow / deny / confirm) | `server/policy.py`, `policy.default.yaml` | working |
| Orchestrator (validate, policy, approval, dispatch) | `server/orchestrator.py` | working |
| Eera interoperability (independent agent connector) | `D:\Project Work\Eera\syrus_connector` | working |
| Hash-chained audit log with head anchor | `server/db.py` | working |
| Device agent + host adapter | `src/syrus/agent` | working |
| LLM planner (Ollama, Qwen3-8B) | `server/planner.py` | written, **not yet benchmarked** |
| WireGuard overlay, QLoRA fine-tuning, benchmark | | not started |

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

## Known limitations

- Transport is TLS over the existing network. A WireGuard overlay (doc 02) is not built yet.
- Pending approvals and running tasks do not survive a control-plane restart; they are marked `interrupted`.
- The admin token is a file on the control-plane host. There is no web dashboard yet.
- Windows file-permission hardening for key files is not implemented (POSIX `chmod 600` is a no-op there).
- Tasks run steps sequentially, and step results are not fed back to the model.
