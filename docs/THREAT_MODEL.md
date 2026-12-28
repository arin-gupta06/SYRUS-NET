# SYRUS-NET Threat Model & Safety Invariants

**Status:** Active baseline (post-`v1.0.0`)  
**Scope:** Local-first control plane, planner/fast-path router, policy gateway, risk monitor, device/agent WebSocket links, Windows `pilot.*` automation, Eera connector, and Electron/web HUD.

This document is grounded in SYRUS's actual code boundaries and informed by:
- **NIST SP 800-207** (Zero Trust Architecture) & **Saltzer & Schroeder** (complete mediation, least privilege, fail-safe defaults)
- **OWASP Top 10 for LLM Applications** (prompt injection, excessive agency, improper output handling)
- **MITRE ATLAS** (agent/tool-use hijack, untrusted context poisoning)
- **AI Control** (Greenblatt et al., 2023, `arXiv:2312.06942`) — safety holds even if the planner proposes unsafe or subverted steps
- **Constitutional AI** (Bai et al., 2022, `arXiv:2212.08073`) — explicit principles explain *why* an action pauses for human approval

---

## 1. Trust Boundaries

```
[Owner / Voice / HUD]
        │  HTTPS + admin token / session cookie + CSRF (or local auto-sign-in)
        ▼
[Control Plane: FastAPI + Orchestrator]
   ├──► [Planner: Ollama / ModelBroker]     (UNTRUSTED proposal source)
   ├──► [WorldModel / MemoryStore / Qdrant] (EVIDENCE only; never authority)
   ├──► [PolicyEngine + PlanMonitor]        (TRUSTED deterministic gate)
   ├──► [Audit Log (hash-chained, signed)]  (TAMPER-EVIDENT record)
   │
   │  WSS + Ed25519 challenge + signed jobs (optional WireGuard overlay)
   ├──► [Device Agent] ──► Allowlisted commands, rooted fs.*, pilot.* UI
   └──► [Independent Agent (e.g. Eera)] ──► Isolated key & policy
```

### Core Security Invariants (Non-Negotiable)
1. **Fail-closed default:** If no policy rule matches, the effect is `deny`. Errors in validation, signature verification, or parsing never permit execution.
2. **Proposals are never authority:** Outputs from Ollama (`Planner` / `ModelBroker`), `WorldModel`, `MemoryStore`, or tool observations (`UNTRUSTED_TOOL_OUTPUT`) cannot grant permissions, consume consent grants on tainted steps, or skip policy checks.
3. **Complete mediation & cryptographic binding:** Every job sent to a device/agent is Ed25519-signed by the control plane and bound to target ID, expiry, and replay nonce. Devices reject forged, expired, misaddressed, or replayed jobs.
4. **Honest degradation:** When a dependency is unavailable (e.g., Ollama down, device offline, circuit breaker open), SYRUS fails fast and reports the exact cause in plain language via `/readyz` and task errors rather than returning opaque connection errors.
5. **Explainable human escalation:** Any step requiring confirmation carries a deterministic risk tier (`low` / `medium` / `high` / `critical`) and a plain-language rationale naming the triggered principle (blast radius, reversibility, sensitive-path proximity, or untrusted-input taint).
6. **Least privilege on the host:** No arbitrary shell; filesystem ops stay inside configured `roots`; sensitive paths escalate to `confirm`; `pilot.*` respects allowlisted windows and yields to real user input (`GetLastInputInfo`).
7. **Tamper-evident auditability:** Security-relevant events (enrollment, policy decisions, approvals, job dispatch, breaker trips, monitor escalations) are written to the hash-chained, Ed25519-signed audit log.

---

## 2. Threat Matrix

| ID | Threat (Ref.) | Trust Boundary | Current Control | Open Risk / Follow-Up |
| :--- | :--- | :--- | :--- | :--- |
| **T1** | Prompt injection via file/web/tool output (OWASP LLM01) | Device → Orchestrator → Planner | `UNTRUSTED_TOOL_OUTPUT` delimiters, size caps, `GRANT_BLOCKING_TAINTS`, deterministic re-validation of every follow-up step | Add automated adversarial prompt suite to CI |
| **T2** | Excessive agency / unsafe plan step (OWASP LLM06, AI Control) | Planner → Orchestrator | Strict Pydantic `PlanPayload`, capability schema validation, default-deny `PolicyEngine`, `PlanMonitor` risk scoring + constitutional approval rationale | Fine-tune planner to reduce unsafe proposals upstream |
| **T3** | Forged, replayed, or misaddressed job | Network → Device Agent | Ed25519 signed jobs, target ID check, TTL expiry, replay cache, TLS + optional WireGuard overlay | Validate live WireGuard `syrus0` tunnel on 2nd physical machine |
| **T4** | Secret exposure via `fs.read`/`fs.list` or logs | Planner/Agent → Host FS / Logs | Rooted folders, `is_sensitive_path` escalation to `confirm`, `redaction.py`, ACL-hardened key files | OS-level sandbox (Job Object / AppContainer / bubblewrap) for child processes |
| **T5** | Unauthenticated local/LAN takeover | Network → Control Plane | Admin token, session cookies with CSRF check, standby read-only fencing | Hardware-backed mobile/watch biometric approval anchor |
| **T6** | Dependency outage causing opaque or cascading failures | Server → Ollama / Devices | `CircuitBreaker` + `/healthz` + `/readyz` + Prometheus `/metrics` (fast-fail with readable error) | Add per-device circuit breaker telemetry in HUD |
| **T7** | Audit log tampering or silent loss | Local disk → Operator | SHA-256 hash chain + Ed25519 signed head (`syrus ctl verify`) | External off-host audit head anchoring |
| **T8** | Agentless Wi-Fi/LAN/Bluetooth device spoofing | LAN/BLE → Control Plane | Agentless discovery treated strictly as lower-trust, protocol-limited data; never enrolled as Ed25519 device | Explicit policy tier before adding mDNS/BLE actions |
| **T9** | Compromised / runaway `pilot.*` UI automation | Orchestrator → Desktop UI | Allowlisted apps/windows, visual cursor overlay, `GetLastInputInfo` user preemption, emergency stop | Stronger UIA element verification before click/type |

---

## 3. Verification Mapping

| Invariant | Proven By |
| :--- | :--- |
| Default-deny policy & taint blocks grants | `tests/test_policy.py`, `tests/test_consent.py`, `tests/test_invariants.py` |
| Signed jobs reject forgery/replay/expiry | `tests/test_agent_security.py`, `tests/test_security_review.py` |
| Canonical serialization & sensitive paths | `tests/test_invariants.py`, `tests/test_security.py` |
| Breaker fast-fail & health/metrics exposure | `tests/test_resilience_monitor.py` |
| Risk monitor monotonicity & rationale | `tests/test_resilience_monitor.py` |
| Crash recovery & audit integrity | `tests/test_crash_recovery.py`, `tests/test_failover_integration.py` |

