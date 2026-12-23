# SYRUS-NET Architecture v2
## A bounded, high-autonomy computing fabric

**Status:** proposed target architecture. This is not a claim that every component is implemented.

The goal is a persistent system that can perceive permitted context, coordinate devices and agents, pursue long-running objectives and recover from failures. It must feel fast and proactive without becoming an authority over its own limits.

The central design rule is:

> **The model is never in the trusted computing base. Deterministic infrastructure authorizes, executes, verifies and audits every effect.**

SYRUS can coordinate many devices and agents, but it cannot grant itself permissions, rewrite its safety rules, replicate without enrollment, hide actions or treat external content as authority.

---

## 1. Design goals

1. **Local-first operation:** ordinary work continues without internet access or a cloud model.
2. **One authority at a time:** many devices and agents may execute, but only one active authority can authorize at any instant.
3. **No model-mediated permission:** a model may propose an action; policy, grants and explicit permits authorize it.
4. **Provenance everywhere:** every fact, result, instruction and action carries origin, sensitivity, expiry and trust metadata.
5. **Bounded autonomy:** every objective has time, action, resource, data and failure budgets.
6. **Fast path without models:** pre-authorized and deterministic operations do not wait for an LLM.
7. **Honest recovery:** unknown outcomes are reconciled, not blindly retried.
8. **Independent emergency control:** stop, revocation and safe-state behavior must work without the planner.

### Performance targets to validate

These are engineering targets, not current measurements:

- Less than 50 ms median control-plane overhead for a pre-authorized LAN operation, excluding execution.
- Less than 1 second from a connected agent receiving a revocation to refusing new work.
- Warm, simple planning under 3 seconds on the reference hardware, measured per model.
- No duplicate non-idempotent execution in crash/fault-injection tests.
- All privileged actions have a signed authorization envelope and an audit record.
- Local control and audit remain available when external model services are unavailable.

---

## 2. System shape

SYRUS is divided into six planes. Keeping them separate prevents the model, network and UI from becoming hidden authority paths.

```text
 Interaction plane
 voice | Android | watch | dashboard | CLI | Eera
                         |
                         v
 Authority plane
 identity | policy | permits | grants | provenance | audit
                         |
                         v
 Cognition plane
 world model | goal engine | model broker | memory/RAG | simulator
                         |
                         v
 Coordination plane
 task graph | scheduler | leases | event bus | recovery
                         |
                         v
 Execution plane
 device agents | Eera agent | app adapters | sandboxed workers
                         |
                         v
 Transport plane
 TLS/IP | Wi-Fi Direct | BLE control | WireGuard | discovery
```

### Authority plane

The authority plane decides what may happen. It does not generate plans and does not need an LLM.

Components:

- Device, agent, workload and user/session identity.
- Policy decision point and versioned policy store.
- Consent grants and short-lived execution permits.
- Capability registry and signed capability manifests.
- Provenance and sensitivity labels.
- Audit log, signed audit head and external anchor.
- Revocation and emergency-stop distribution.

### Cognition plane

The cognition plane interprets ambiguous intent and proposes plans. It has no direct host access.

Components:

- Model registry and broker.
- Role-specific workers: planner, coder, reviewer, perception, retrieval and security advisor.
- World-model query interface.
- Goal decomposition and bounded replanning.
- Local memory and retrieval.
- Simulation and verification support.

A model result is an untrusted artifact until schema, registry and policy checks pass.

### Coordination plane

The coordination plane turns approved objectives into durable, bounded execution.

Components:

- Task-graph compiler and executor.
- Resource-aware scheduler.
- Durable event bus and outbox.
- Attempt, lease and fencing-token management.
- Approval and permit waiter.
- Cross-device transaction coordinator.
- Recovery and reconciliation engine.

### Execution plane

The execution plane performs narrow operations. It never interprets natural language.

- Device agents on Windows, Linux and Android.
- Eera as an independent agent with its own identity and internal controls.
- App adapters using official platform APIs.
- Sandboxed workers for third-party or untrusted workloads.
- Host adapters for allowlisted commands, files and system operations.

### Transport plane

Transport is replaceable and is not an authority boundary by itself.

- Current: TLS over IP with application-level signed sessions.
- Near term: Wi-Fi Direct or hosted hotspot, mDNS/DNS-SD discovery.
- Bluetooth LE: discovery, presence and small control messages.
- Optional WireGuard overlay: private addressing and remote connectivity.
- Bulk data uses IP transports, not BLE.

### Interaction plane

- Local dashboard and CLI.
- Android companion/agent.
- Phone-relayed watch notifications and approvals.
- Voice Permit and fingerprint/face approval.
- Eera's own product UI and internal cognition.

Eera is a peer participant, not the SYRUS UI and not a privileged bypass.

---

## 3. Authority model

### 3.1 Single active authority, many executors

The coordinator must not be elected by an ad hoc score of battery and bandwidth. That creates split-brain risk.

- One authority is active at a time.
- Standby coordinators require replicated state, leases and fencing tokens.
- Device capability scores are used for workload placement, not authority selection.
- With only two nodes, failover must be conservative. Automatic failover without quorum must not allow both nodes to authorize.

The first deployment remains a single control plane with backup/restore. High availability is a later phase.

### 3.2 Identity is separate for each principal

- User/session: who requested or approved.
- Device: which machine is connected.
- Agent: which independent intelligence is acting, such as Eera.
- Workload: which code or model artifact is executing.

Keys should use hardware-backed storage where available: TPM/Windows Hello, Android Keystore, Secure Enclave or equivalent. No agent receives the control-plane private key.

### 3.3 Monotonic attenuation

Delegated authority can only shrink.

An Eera task may receive a grant to read a named workspace and call one approved tool. Eera cannot turn that into permission to read another path, call another tool, send data externally or delegate a broader grant.

Every child envelope must be a subset of its parent envelope.

---

## 4. Core contracts

All inter-component communication uses versioned, typed messages.

### ActionEnvelope

```json
{
  "version": 1,
  "task_id": "tsk_...",
  "step_id": "s1",
  "attempt": 1,
  "idempotency_key": "tsk_...:s1:1",
  "target": {"type": "device|agent", "id": "..."},
  "capability": "fs.read",
  "args": {"path": "..."},
  "args_hash": "sha256:...",
  "authority": {
    "policy_version": "...",
    "decision": "allow|grant|confirm",
    "grant_id": "...",
    "approval_id": "..."
  },
  "provenance": {
    "origin": "owner|trusted|model|untrusted|external|tool_output",
    "source_refs": ["..."]
  },
  "data_labels": ["personal"],
  "budget": {"deadline": 0, "max_result_bytes": 0},
  "lease_epoch": 0,
  "expires_at": 0,
  "signature": "..."
}
```

The envelope binds authority to the exact target, operation, arguments, provenance and expiry. Changing the plan invalidates it.

### ResultEnvelope

Results carry:

- Attempt and envelope IDs.
- Success, failure, cancelled or unknown status.
- Typed output or result references.
- Provenance and sensitivity labels.
- Verification state.
- Redaction state.
- Signature of the executing principal.

Large results are references to controlled objects, not text injected into another model's prompt.

### WorldFact

A world fact includes:

- Subject, predicate and typed value.
- Source and provenance.
- Observed time and expiry.
- Confidence.
- Sensitivity label.
- Signature where appropriate.

Facts expire. A stale "device online" or "screen contains password" fact cannot authorize action indefinitely.

### Goal

An objective includes:

- Desired outcome and acceptance checks.
- Allowed devices, agents, data and external destinations.
- Autonomy level and budget.
- Deadline and retry policy.
- Replan limits.
- Approval requirements.

---

## 5. World model

The world model is the system's structured situational awareness.

Entities include devices, agents, apps, capabilities, resources, data objects, people, places, goals, tasks, grants, policies and events.

The model is event-sourced with materialized views:

- Durable event log and outbox.
- In-memory indexes for fast queries.
- TTL on volatile facts.
- Source attribution on every fact.
- Sensitivity and access labels on every object.

Examples:

- `laptop --has_capability--> exec.run(test)` expires when the agent disconnects.
- `report.pdf --stored_on--> nas --label--> personal`.
- `Eera --can_accept--> eera.task.submit` expires if its host is revoked.

No global world model is dumped into prompts. Each task receives only the minimum relevant slice.

---

## 6. Goal engine

Long-running autonomy is managed as a state machine, not a continuous model loop.

```text
objective
  -> candidate plan
  -> structural and semantic validation
  -> simulation / dry-run
  -> policy and permit requirements
  -> durable task graph
  -> scheduled execution
  -> outcome verification
  -> permission receipt
```

### Rules

- The model proposes a candidate plan; the orchestrator compiles it into a valid graph.
- A plan is not authorization.
- Each step has preconditions and postconditions.
- Replanning is bounded by the objective's budget.
- A downstream model never receives raw tool output as a system instruction.
- Results flow through typed references and validated artifacts.
- Non-idempotent steps are not blindly retried.
- A task with an uncertain effect enters `unknown` and requires reconciliation.

### Scheduling

The scheduler considers:

- Capability and OS.
- Data locality.
- CPU, GPU, RAM, battery and thermal state.
- Network transport and latency.
- Model residency and cold-start cost.
- Trust level and data classification.
- Deadline and priority.

Workload placement is separate from authority placement.

---

## 7. Model and multi-agent architecture

### 7.1 Deterministic fast path first

The fastest safe path is no model at all.

- Pre-authorized status checks run directly.
- Exact commands and workflows use compiled templates.
- A small router model is optional and only handles narrow classification.
- The large model is invoked when the request is ambiguous or requires decomposition.

### 7.2 Role-based workers

- Planner: produces candidate task graphs.
- Coder: produces patches or artifacts, never executes its own output.
- Reviewer: checks artifacts against explicit criteria; cannot approve its own work.
- Perception: converts permitted media into structured, labeled observations.
- Retriever: finds relevant local references with citations.
- Security advisor: classifies anomalies; cannot change policy.
- Verifier: checks declared postconditions. Deterministic checks take precedence over model judgments.

### 7.3 Model broker

The broker owns model discovery, selection, residency, timeouts and provenance.

It records:

- Model name and digest.
- Local versus remote status.
- Role and health.
- Context limit and capabilities.
- Cold/warm latency.
- Memory footprint.
- Allowed data labels.

On the 8 GB GPU, assume one large model is resident at a time until measurements prove otherwise. Multiple 7–8B models must not be treated as a free parallel pool.

Remote models are disabled by default. A remote call requires an explicit per-task egress grant and a redacted payload.

### 7.4 Agent contracts

Each independent agent receives:

- Objective and acceptance checks.
- Input references.
- Allowed tools and destinations.
- An attenuated grant.
- Budget and deadline.
- Expected artifact schema.

Eera keeps its own UI, memory and internal controls. SYRUS does not import Eera internals, and Eera does not inherit SYRUS authority.

---

## 8. Memory and retrieval

Memory is split into three classes:

1. **Episodic:** what happened, with provenance and retention.
2. **Semantic:** user-approved facts and preferences.
3. **Procedural:** versioned, signed workflow templates that the user can inspect, edit and revoke.

Memory is not a single prompt prefix.

- Retrieval uses access labels, provenance and TTL.
- Retrieved content is data, not instructions.
- Sensitive data is excluded from model context unless needed.
- External content remains tainted.
- Deletion and retention are enforceable.
- Cloud embeddings require explicit permission.

Start with a local index. Add Qdrant or another service only if scale requires it.

---

## 9. Autonomy and safety controls

### Autonomy levels

- L0: observe.
- L1: suggest.
- L2: act within a specific lease.
- L3: execute a bounded multi-step workflow.
- L4: select among pre-approved recovery strategies after validation.

There is no level where SYRUS defines its own authority.

### Autonomy lease

A lease constrains:

- Subject and target.
- Capabilities and argument constraints.
- Data sources and destinations.
- Time, rate and usage.
- Resource budget.
- Verification and rollback requirements.
- Approval conditions.

### Proactivity

The proactive engine may observe and prepare suggestions freely. Side effects require a lease or a permit.

### Emergency stop

Emergency stop is independent of the model and planner.

- Local keyboard shortcut or hardware action.
- Dashboard and CLI.
- Phone/watch action.
- Network-level revocation.
- Device-side safe state.

Stopping a model must not stop the stop mechanism.

### Prohibited capabilities

- Runtime self-modification of policy or safety code.
- Unenrolled self-replication.
- Self-granted permissions.
- Autonomous exploitation or retaliation.
- Hidden persistence, memory or egress.
- Treating tool output as a higher-priority instruction.
- Automatic execution of actions found in web pages, email or documents.

Signed software updates may be proposed, tested and installed through a separate authorized release process.

---

## 10. Performance architecture

Peak performance comes from removing unnecessary work.

- Direct pre-authorized operations bypass model inference.
- Persistent device/agent connections avoid repeated handshakes.
- Capability and policy snapshots are cached with short revocation epochs.
- Data-plane transfers go directly between devices with scoped tickets.
- The control plane carries metadata, not large file payloads.
- Queues are bounded and have explicit backpressure.
- Deadlines and cancellation propagate across steps.
- Model calls are serialized or queued when memory cannot hold concurrent models.
- Background telemetry yields to interactive control and permits.
- The world model is queried incrementally instead of injected wholesale.

Priority order:

1. Emergency stop and revocation.
2. Permit requests.
3. Interactive control.
4. Active task execution.
5. Model inference.
6. Background indexing and telemetry.

---

## 11. Security architecture

### Trust boundaries

- Owner input is authenticated but still constrained.
- Device and agent identities are verified.
- Model output is untrusted.
- Tool and web content is untrusted until validated.
- External services are separate trust domains.
- Compromise of one agent must not expose its host or peers.

### Required controls

- Hardware-backed keys where available.
- Signed and versioned capability manifests.
- Trust Diff: changed tools, schemas or permissions require review.
- OS-appropriate sandboxing for third-party workloads.
- Secret storage outside model context.
- Egress policy with destination and data-class checks.
- Signed audit heads anchored outside the mutable database.
- Signed releases and rollback.
- Rate limits and anomaly detection.
- Defensive response only; no autonomous counter-attack.

---

## 12. Deployment topologies

### Development

One computer runs the control plane, device agents, Eera backend and Eera connector.

### Home

- Always-on mini PC/NAS hosts the primary authority.
- Laptops and desktops run device agents.
- Phone runs the companion/agent.
- Watch receives phone-relayed permits and status.
- Local model inference runs on the machine with suitable resources.

### Mobile

- Phone hotspot or Wi-Fi Direct provides the network.
- A pre-designated coordinator runs on the phone or laptop.
- Agents continue local operations within valid leases.
- State synchronizes when connectivity returns.

### Offline

Basic approved operations continue. Privileged actions fail closed unless explicitly covered by an unexpired local lease.

---

## 13. Migration from the current implementation

### Keep

- `policy.py`, `consent.py` and the authorization model.
- `db.py`, durable tasks, attempts and signed audit.
- `hub.py` session and signed-job model.
- `models.py` registry/broker.
- `agent/` host adapter and replay protection.
- Eera's independent connector.
- The dashboard and CLI.

### Refactor

- Split `orchestrator.py` into goal compiler, scheduler, executor and recovery manager.
- Turn `hub.py` into a transport-neutral session gateway.
- Add provenance and result references to step execution.
- Add a durable event log/outbox and world-model materializer.
- Add ActionEnvelope and ResultEnvelope versioning.

### Add

- World model and goal engine.
- Android companion/agent and Keystore identity.
- Voice Permit service and fingerprint-signed approvals.
- Transport abstraction and local discovery.
- OS sandboxing and signed capability manifests.
- Cross-device transaction coordinator.
- Simulation and permission receipts.

### Do not add yet

- Ad hoc leader election.
- Multiple active control planes.
- General autonomous code execution.
- A fleet of simultaneously resident large models.
- Runtime self-training or self-patching.

---

## 14. Delivery sequence

### Stage 0: Verified baseline

- Git repositories and CI.
- Permanent integration tests.
- Backup, restore, migrations and service packaging.
- Documented threat model and recovery behavior.

### Stage 1: Contracts, provenance and world model

- Versioned ActionEnvelope, ResultEnvelope and WorldFact.
- Durable event log, outbox and world-model queries.
- Cross-agent provenance and attenuation.

**Gate:** an Eera result cannot be reinterpreted as an owner instruction or broader authority.

### Stage 2: Goal engine and scheduler

- Persistent objectives and task graphs.
- Typed result references.
- Budgets, deadlines, verification and bounded replanning.
- Resource-aware placement.

**Gate:** a multi-step task survives restart and does not duplicate non-idempotent work.

### Stage 3: Android and hands-free permits

- QR enrollment, Android Keystore identity and companion UI.
- Voice Permit, fingerprint-signed permits and optional face/hand modes.
- Phone-relayed watch approvals.
- Physical PC-to-phone tests.

**Gate:** a real task pauses for a verbal or fingerprint permit and resumes without a button-based admin token.

### Stage 4: Transport and coordinator resilience

- Transport abstraction, Wi-Fi Direct/hotspot and mDNS.
- BLE discovery and small control messages.
- Optional WireGuard remote connectivity.
- Replicated authority state and conservative failover.

**Gate:** two physical devices operate without internet, revoke within the target and never authorize from two active coordinators.

### Stage 5: Proactivity and bounded self-healing

- Event-driven objectives.
- Pre-authorized runbooks.
- Failure detection and alternate-device execution.
- Simulation, rollback where possible and emergency stop.

**Gate:** injected failures produce bounded recovery without privilege expansion or untracked side effects.

### Stage 6: Distributed resources and advanced perception

- Shared inference, storage and bounded compute.
- Voice/vision perception under scoped permissions.
- Cross-device transactions and permission receipts.

---

## 15. First end-to-end demonstrator

The architecture should be proven with one workflow:

> “Prepare the workstation, run the approved build, ask Eera to analyze failures, and show me the result on my phone.”

Required behavior:

1. Android joins with QR and gets a device-bound identity.
2. The request produces a typed goal and task graph.
3. Eera receives only its delegated objective and scope.
4. A consequential step requests a verbal or fingerprint permit.
5. The exact plan hash is signed on the phone.
6. Work executes on the workstation through the device agent.
7. Eera receives a typed result reference, not an unbounded transcript.
8. The phone shows progress and a permission receipt.
9. A revoked phone cannot approve or reconnect.
10. Restart and failure tests leave no duplicate non-idempotent execution.

This is the point at which SYRUS starts to feel like a persistent coordinated system rather than a collection of tools.
