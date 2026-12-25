# SYRUS-NET Operator Runbook

This runbook covers day-to-day operation, security incident response, failover, and benchmark/training checks for SYRUS-NET v1.0.0.

## 1. Control plane initialization and startup

```powershell
syrus init                                   # creates keys, private CA, policy.yaml -> ~/.syrus/server
syrus serve                                  # listens on https://127.0.0.1:8443
```

To accept connections from other devices on the LAN or overlay:

```powershell
syrus init --host <control-plane-ip-or-dns>
syrus serve --bind 0.0.0.0
```

Verify control-plane health and key-file permissions:

- Windows: `icacls $env:USERPROFILE\.syrus\server\tls\ca.key` should show only your user account (`(F)`), with inheritance disabled.
- Linux/macOS: data dir `0700`, private keys and `admin_token` `0600`.

## 2. Enrolling devices and independent agents (Eera)

### Device enrollment

1. Issue a single-use enrollment token on the control plane:
   ```powershell
   syrus ctl token --tag laptop
   ```
2. On the target device (with `ca.pem` copied from the control plane):
   ```powershell
   syrus agent enroll --server https://<control-plane>:8443 --ca ca.pem --token <TOKEN> --name laptop
   syrus agent run
   ```
3. Confirm registration:
   ```powershell
   syrus ctl devices
   ```

### Independent agent (Eera) enrollment

1. Issue a single-use agent token bound to an enrolled host device and an explicit capability allowlist:
   ```powershell
   syrus ctl agent-token --name eera --host eera-host
   ```
2. Enroll and connect from the Eera connector (`<EERA_HOME>/syrus_connector`).
3. Confirm agent status:
   ```powershell
   syrus ctl agents
   ```

## 3. Running tasks, approvals, and consent grants

- Direct capability execution (policy-checked):
  ```powershell
  syrus ctl run laptop system.info
  syrus ctl agent-run eera eera.status
  ```
- Natural-language planning (requires local Ollama with `qwen3:8b` or compatible configured model):
  ```powershell
  syrus ctl ask "how much free disk does the laptop have?"
  ```
- Dry-run policy/authorization check without execution:
  ```powershell
  syrus ctl dry-run laptop exec.run --args '{"command_id":"hostname"}'
  ```
- Manage pending human approvals:
  ```powershell
  syrus ctl approvals
  syrus ctl approve <approval_id>
  syrus ctl deny <approval_id>
  ```
- Inspect tasks, dispatch attempts, and cancel running tasks:
  ```powershell
  syrus ctl tasks
  syrus ctl attempts <task_id>
  syrus ctl cancel <task_id>
  ```
- Expiring consent grants (never usable by untrusted/tool-output-tainted steps):
  ```powershell
  syrus ctl grants
  syrus ctl grant --device laptop --capability exec.run --ttl 300
  syrus ctl grant-revoke <grant_id>
  ```

## 4. Audit verification

Inspect recent audit entries and verify the hash chain and signed head anchor:

```powershell
syrus ctl audit
syrus ctl verify
```

If `syrus ctl verify` reports tampering (`ok: false`), treat the control plane database as compromised: stop `syrus serve`, preserve the database for forensics, and restore from a verified failover snapshot or re-initialize.

## 5. Revocation and incident response

- Revoke a compromised or retired device (immediately drops its live WebSocket session, blocks reconnects, removes its WireGuard peer if configured, and disconnects any independent agents hosted by it):
  ```powershell
  syrus ctl revoke <device_name>
  ```
- Revoke an independent agent without revoking its host:
  ```powershell
  syrus ctl agent-revoke <agent_name>
  ```

## 6. WireGuard overlay (optional)

1. Initialize overlay configuration on the control plane:
   ```powershell
   syrus overlay init --endpoint <public-or-lan-ip:51820> --require
   ```
   Omit `--require` during rollout if you want plain TLS fallback when a device connects outside the tunnel.
2. Enroll devices with `--overlay`:
   ```powershell
   syrus agent enroll --server https://<control-plane>:8443 --ca ca.pem --token <TOKEN> --name laptop --overlay
   ```
3. Inspect or re-sync peers:
   ```powershell
   syrus ctl overlay
   syrus ctl overlay-sync
   ```

> Note: Bringing up the `syrus0` WireGuard interface requires `wg` / WireGuard installed and administrator privileges. Without `wg`, SYRUS-NET continues over plain TLS and `syrus ctl overlay` reports why.

## 7. Manual standby failover

1. Export an encrypted, signed snapshot from the active primary:
   ```powershell
   syrus failover export --out primary.syrus
   ```
2. Import on the standby machine (verifies manifest signature, file hashes, and audit chain; starts read-only):
   ```powershell
   syrus failover import primary.syrus
   ```
3. Configure agents to know about the standby URL:
   ```powershell
   syrus agent add-standby https://<standby>:8443
   ```
4. During a primary outage, promote the standby (increments signed epoch) and start `syrus serve`:
   ```powershell
   syrus failover promote
   syrus serve --bind 0.0.0.0
   ```
5. When the old primary returns, demote or stop it so it cannot serve stale sessions:
   ```powershell
   syrus failover demote
   ```

## 8. Planner benchmark and training pipeline

Run and compare planner benchmarks (requires Ollama):

```powershell
syrus bench run --model qwen3:8b
syrus bench compare bench-results/<base>.json bench-results/<candidate>.json
```

Regenerate synthetic training data, check for benchmark leakage, and run offline validation (CPU only, no GPU):

```powershell
python training/generate_dataset.py --seed 42
python training/leakcheck.py training/data/train.jsonl training/data/eval.jsonl
python training/finetune_syrus.py --train-file training/data/train.jsonl --eval-file training/data/eval.jsonl --validate-only
```

