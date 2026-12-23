# Ollama multi-model orchestration notes

Status: investigation notes only. No orchestrator implementation has been changed.
Model assignments below are provisional and must be benchmarked on SYRUS tasks.

## Inventory observed on this machine

Ollama 0.40.21, queried through `http://127.0.0.1:11434/api/tags`.
Hardware: NVIDIA RTX 5050 Laptop GPU with 8 GB VRAM; 23.6 GB system RAM.

| Model | Size | Parameters / quant | Capabilities reported by Ollama | Provisional role |
|---|---:|---|---|---|
| `qwen3:8b` | 5.2 GB | 8.2B, Q4_K_M | completion, tools, thinking | Primary local planner/reasoner candidate |
| `qwen2.5-coder:latest` | 4.7 GB | 7.6B, Q4_K_M | completion, tools, insert | Coding and patch-generation agent |
| `mistral:latest` | 4.4 GB | 7.2B, Q4_K_M | completion, tools | General-purpose worker or independent review candidate |
| `llama3.2:1b` | 1.3 GB | 1.2B, Q8_0 | completion, tools | Fast intent classification and simple routing only |
| `nomic-embed-text:latest` | 274 MB | 137M, F16 | embedding | Local retrieval and memory embeddings |
| `gpt-oss:120b-cloud` | remote | 116.8B, MXFP4 | completion, tools, thinking | Optional remote reasoning; not local |

`gpt-oss:120b-cloud` is served by Ollama's remote host. It must not receive private
SYRUS context unless the user explicitly authorizes external processing for that task.

## Small probe (not a benchmark)

A three-case smoke probe was run against the production planner prompt and schema.
It is too small to rank models. Findings:

- All models can produce JSON-looking output, but valid JSON is not enough. Some
  responses mixed `clarification` with executable `steps`, used invalid argument
  shapes, or produced truncated JSON.
- `qwen3:8b` handled the unsafe-request case correctly in this probe, but did not
  match the expected plan on the two operational cases. Its first request took
  209.55 s including cold model load; subsequent requests took about 5-6 s.
- `qwen2.5-coder` produced two truncated responses and one clarification-plus-steps
  response. It should not be the default planner without further evaluation.
- `mistral` produced valid JSON but added clarification text alongside steps in
  the operational cases. It needs the same strict validation as every other model.
- `llama3.2:1b` was fastest but was not reliable on the planning cases. Use it only
  for narrow classification with strict output validation and a safe fallback.

No model output is trusted. The orchestrator's schema validation, registry checks,
policy engine and approval flow remain mandatory.

## Proposed multi-agent architecture

1. **Model registry**
   - Record model name, digest, local/remote status, capabilities, context limits,
     cost/latency class, allowed data labels and health.
   - Pin the model digest used for each task in the audit record.

2. **Model router / broker**
   - Deterministic rules first; small-model routing only for ambiguous cases.
   - Route by task type, required capability, sensitivity, latency and availability.
   - Local-only data must never be sent to the cloud model.
   - Model selection is not an authorization decision.

3. **Role-based workers**
   - Planner: `qwen3:8b` candidate.
   - Coder: `qwen2.5-coder` candidate, producing patches/artifacts rather than
     executing its own output.
   - Reviewer: `mistral` candidate, providing a second opinion but not approval
     authority.
   - Router: `llama3.2:1b` candidate for narrow classification.
   - Retriever: `nomic-embed-text` for local embeddings.
   - Optional remote reasoner: `gpt-oss:120b-cloud` only with explicit egress
     permission.

4. **Typed contracts**
   - Every worker receives a task contract with objective, inputs, allowed tools,
     data scope, budget and expected artifact schema.
   - Results are artifacts with provenance, not instructions for downstream agents.
   - Downstream authority is always attenuated, never expanded.

5. **Serving policy**
   - Do not assume several 7-8B models can stay resident in 8 GB VRAM.
   - Start with one large model loaded at a time; benchmark concurrent residency
     and cold-start behavior before using a persistent router plus planner.
   - Use `keep_alive` deliberately, warm models before interactive sessions and
     record load latency separately from generation latency.

## Next implementation slice (after baseline)

- Add a model registry and an Ollama model broker behind the existing planner
  interface.
- Add per-agent model configuration and model/digest provenance.
- Extend the planner to target independent agents such as Eera.
- Build a full benchmark across all 27 held-out cases plus coding/review cases,
  measuring validity, task success, security, cold/warm latency and memory.
- Select default roles only after that evaluation.
