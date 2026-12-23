# SYRUS-NET ten-day full-product execution plan

> **Superseded (14 Dec 2026)** by the nine-day v1.0 release plan (Day 1 hygiene and key hardening →
> Day 9 release sign-off). Kept for its acceptance criteria, which still apply.

This is a full-product build plan, not an MVP plan. The goal is to integrate the
security kernel, world model, goal engine, model orchestration, Android, voice/fingerprint
permits, transport and bounded proactivity into one system.

## Non-negotiable acceptance criteria

1. No privileged effect without a valid authorization envelope.
2. No model-created policy, grant, permit or self-modification.
3. Untrusted/external/model-derived content cannot consume pre-approved grants.
4. Every agent-to-agent handoff has typed provenance and attenuated authority.
5. Non-idempotent operations are never blindly retried after uncertain outcomes.
6. Revocation and emergency stop work without a model.
7. Remote model calls are disabled unless explicitly enabled for a task.
8. The system continues basic approved local functions when the model is unavailable.

## Scope freeze

Out of scope for these ten days:

- Training a new foundation model or running QLoRA.
- A new kernel or OS.
- Self-replicating agents.
- Runtime policy/safety-code modification.
- Unrestricted shell/accessibility control.
- A polished visual identity. The dashboard stays functional so the user can replace it.

## Tracks and definition of done

### Track A — Foundation and release discipline

- Git baseline and CI configuration.
- Database migrations and backup/restore.
- Persistent integration tests for enrollment, Eera, policy, grants, restart and audit.
- Windows service/background-agent packaging.
- Certificate rotation and external audit-anchor design.

**Done:** a clean checkout installs, tests, backs up and restores; live integration tests
are repeatable without ad hoc temporary scripts.

### Track B — World model and goal engine

- Durable world events and typed, expiring facts with provenance (started).
- World queries for devices, agents, apps, resources, tasks and user preferences.
- Goal objects with acceptance checks, budgets and autonomy levels.
- Goal compiler, task graph, bounded replanning and typed result references.
- Cross-agent provenance and monotonic grant attenuation.

**Done:** a multi-step goal can be paused, restarted and inspected without trusting
model output or duplicating non-idempotent effects.

### Track C — Model and agent orchestration

- Ollama model registry/broker (implemented) and role-based workers.
- Model health, residency, cold-start policy and digest provenance.
- Typed task contracts for coder, reviewer, perception, retriever and security advisor.
- Full held-out benchmark for every enabled role.
- Eera contract support for multi-step handoffs and result references.

**Done:** each enabled model has measured validity, latency and security behavior;
failed workers degrade safely to deterministic functions.

### Track D — Android companion and trust anchor

- Native Android project with QR enrollment and Keystore-backed identity.
- Device session, status, tasks, cancellation and approval UI.
- Signed permit API bound to plan hash, nonce and expiry.
- Fingerprint approval using BiometricPrompt and an authentication-bound key.
- App adapters using official Android intents/APIs with scoped consent.
- Watch relay for status and permits.

**Done:** a physical Android phone can enroll, receive a task, approve with fingerprint,
be revoked, and cannot reuse a permit. Watch support is validated only for the actual
Fire-Boltt model supplied by the user.

### Track E — Voice and hands-free permits

- Local speech-to-text and text-to-speech adapters.
- Voice session state machine with allow once, allow for task, allow for duration,
  deny and explain.
- Fresh challenge binding and short expiry.
- Optional face/hand gesture signals where supported; OS biometric verification for
  sensitive operations.
- Audit transcript without retaining raw audio by default.

**Done:** a real paused task resumes through a verbal permit and rejects replay,
ambiguity, unrelated speech and stale plans. Sensitive permits can require the
fingerprint/phone trust anchor.

### Track F — Transport and coordinator resilience

- Transport abstraction over the current WebSocket session.
- Local discovery and pairing.
- Wi-Fi Direct/hotspot path; BLE for discovery and small control messages.
- Optional WireGuard overlay.
- State replication, leases and fencing for one active authority; no score-based
  multi-master election.

**Done:** two physical devices work without internet, survive transport changes and
never authorize from two active coordinators.

### Track G — Proactivity, guardian and bounded self-healing

- Event-driven objective triggers and pre-authorized runbooks.
- Sandboxed third-party workers with resource limits.
- Signed capability manifests and Trust Diff.
- Anomaly detection and defensive isolation.
- Counterfactual dry-run and permission receipts.
- Simulation-backed recovery and independent emergency stop.

**Done:** fault injection produces bounded recovery without privilege expansion,
hidden actions or untracked non-idempotent side effects.

## Day-by-day integration gates

- **Day 1:** baseline, git, tests, architecture contracts and hardware inventory.
- **Day 2:** world model queries, goal schema, provenance envelopes and attenuation.
- **Day 3:** durable goal compiler, scheduler and typed result references.
- **Day 4:** model role workers, benchmark harness and Eera multi-step contracts.
- **Day 5:** Android enrollment, Keystore identity, sessions and fingerprint permits.
- **Day 6:** voice permits, watch relay and physical PC/Android integration.
- **Day 7:** transport abstraction, local discovery and offline test.
- **Day 8:** proactivity, signed manifests, sandboxing and emergency stop.
- **Day 9:** full failure/adversarial/recovery suite and performance tuning.
- **Day 10:** release candidate, backup/restore rehearsal, documentation and gap report.

The day gates are integration checkpoints. A track is not "done" because code exists;
it must pass its tests and physical-device checks where hardware is available.

## Hardware/access needed from the owner

- Exact Android phone model and a way to install/run a debug build.
- Exact Fire-Boltt watch model.
- Confirmation of whether the phone and watch can be used for physical tests.
- Permission to initialize git and commit the baseline.

If a device or SDK is unavailable, the track remains a prototype and is reported as
such rather than being presented as production-ready.
