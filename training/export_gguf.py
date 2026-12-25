#!/usr/bin/env python3
"""Turn a trained SYRUS QLoRA adapter into an Ollama model tag.

Two modes:

* ``merged`` (default, for Ollama): merge the adapter into the 16-bit base with PEFT,
  convert the merged model to GGUF with llama.cpp's ``convert_hf_to_gguf.py``, quantize it
  to 4-bit (``Q4_K_M`` by default) with ``llama-quantize`` and write a Modelfile
  ``FROM ./model.gguf``. Ollama 0.34.1 and later reject ``ADAPTER`` lines and no longer
  quantize GGUF files, so this is the only route into a current Ollama.
* ``lora``: convert just the adapter to a GGUF LoRA with ``convert_lora_to_gguf.py``,
  for ``llama-server --lora adapter.gguf`` on top of a base GGUF. No Modelfile.

Then ``ollama create <tag> -f Modelfile`` and compare against the base:

    syrus bench run --model qwen3:8b
    syrus bench run --model <tag>
    syrus bench compare bench-results/<base>.json bench-results/<tag>.json

``--dry-run`` checks inputs and prints every command without importing torch or running
anything, so it works on any CPU machine. Run this on the training machine (it needs the
base weights and a llama.cpp checkout); only the final GGUF/Modelfile needs to come back.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

QUANT_TYPES = ("Q4_K_M", "Q4_K_S", "Q5_K_M", "Q8_0")
TAG_RE_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-_.:/")


def modelfile(gguf: str, base: str) -> str:
    """Planner defaults match syrus.server.planner (temperature 0, 8k context).

    The merged GGUF carries the Qwen3 chat template written by llama.cpp's converter.
    Never emit ADAPTER: current Ollama refuses it.
    """
    return "\n".join([f"# SYRUS planner fine-tune, merged into {base}", f"FROM {gguf}",
                      "PARAMETER temperature 0", "PARAMETER num_ctx 8192"]) + "\n"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def plan_commands(args: argparse.Namespace) -> list[list[str]]:
    llama = args.llama_cpp
    py = sys.executable
    out = args.output_dir
    if args.mode == "lora":
        return [[py, str(llama / "convert_lora_to_gguf.py"), str(args.adapter),
                 "--base", str(args.base_model_dir), "--outfile", str(out / "adapter.gguf"),
                 "--outtype", "f16"]]
    quantize = shutil.which("llama-quantize", path=str(llama / "build" / "bin")) or str(
        llama / "build" / "bin" / "llama-quantize")
    return [
        [py, str(Path(__file__).resolve()), "--merge-only", "--adapter", str(args.adapter),
         "--base-model-dir", str(args.base_model_dir), "--output-dir", str(out)],
        [py, str(llama / "convert_hf_to_gguf.py"), str(out / "merged"),
         "--outfile", str(out / "model-f16.gguf"), "--outtype", "f16"],
        [quantize, str(out / "model-f16.gguf"), str(out / "model.gguf"), args.quant],
    ]


def merge(adapter: Path, base_model_dir: Path, output_dir: Path) -> None:
    """Merge LoRA weights into the 16-bit base with PEFT.

    The base must be loaded in bf16, not 4-bit, so the merged weights are not rounded to
    the 4-bit grid; quantization happens once, afterwards, with llama-quantize. Needs about
    17 GB of RAM (or VRAM) for Qwen3-8B.
    """
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer

    base = AutoModelForCausalLM.from_pretrained(str(base_model_dir), torch_dtype=torch.bfloat16,
                                                low_cpu_mem_usage=True, trust_remote_code=False)
    merged = PeftModel.from_pretrained(base, str(adapter)).merge_and_unload()
    target = output_dir / "merged"
    merged.save_pretrained(str(target), safe_serialization=True)
    AutoTokenizer.from_pretrained(str(adapter)).save_pretrained(str(target))
    print(f"merged model written to {target}")


def check_inputs(args: argparse.Namespace) -> list[str]:
    problems: list[str] = []
    if not (args.adapter / "adapter_config.json").is_file():
        problems.append(f"{args.adapter} has no adapter_config.json (is it the trained adapter dir?)")
    if not (args.base_model_dir / "config.json").is_file():
        problems.append(f"{args.base_model_dir} has no config.json (download the HF base weights)")
    script = "convert_lora_to_gguf.py" if args.mode == "lora" else "convert_hf_to_gguf.py"
    if not (args.llama_cpp / script).is_file():
        problems.append(f"{args.llama_cpp / script} not found (clone github.com/ggml-org/llama.cpp)")
    if not set(args.tag) <= TAG_RE_CHARS or not args.tag:
        problems.append("tag may only contain lowercase letters, digits and -_.:/")
    run = args.adapter / "syrus_run.json"
    if run.is_file():
        info = json.loads(run.read_text())
        base = info.get("base_model", "")
        if "qwen3-8b" not in base.lower().replace("/", "-"):
            problems.append(f"adapter was trained on {base!r}, not Qwen3-8B")
    return problems


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--adapter", type=Path, default=Path("training/output/syrus-qwen3-8b-qlora/adapter"))
    p.add_argument("--base-model-dir", type=Path, required=True,
                   help="local Hugging Face snapshot of Qwen/Qwen3-8B (same revision used for training)")
    p.add_argument("--llama-cpp", type=Path, default=Path("llama.cpp"))
    p.add_argument("--output-dir", type=Path, default=Path("training/output/gguf"))
    p.add_argument("--mode", choices=("merged", "lora"), default="merged")
    p.add_argument("--quant", choices=QUANT_TYPES, default="Q4_K_M")
    p.add_argument("--base-name", default="Qwen/Qwen3-8B", help="recorded in the Modelfile comment")
    p.add_argument("--tag", default="syrus-planner:qlora")
    p.add_argument("--dry-run", action="store_true", help="check inputs and print commands only")
    p.add_argument("--merge-only", action="store_true", help=argparse.SUPPRESS)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.merge_only:
        merge(args.adapter, args.base_model_dir, args.output_dir)
        return 0
    commands = plan_commands(args)
    problems = check_inputs(args)
    text = modelfile("./model.gguf", args.base_name) if args.mode == "merged" else None
    print("Steps:")
    for cmd in commands:
        print("  " + " ".join(shlex.quote(c) for c in cmd))
    if text:
        print(f"  ollama create {args.tag} -f {args.output_dir / 'Modelfile'}")
        print("\nModelfile:\n" + text)
    else:
        print(f"  llama-server -m <qwen3-8b base>.gguf --lora {args.output_dir / 'adapter.gguf'}")
    if problems:
        print("Problems:\n  " + "\n  ".join(problems))
    if args.dry_run:
        print("Dry run: nothing was executed." + (" Fix the problems above first." if problems else ""))
        return 0
    if problems:
        return 2
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for cmd in commands:
        print(f"running: {cmd[0]} ...", flush=True)
        subprocess.run(cmd, check=True)
    artifact = args.output_dir / ("adapter.gguf" if args.mode == "lora" else "model.gguf")
    if text:
        (args.output_dir / "Modelfile").write_text(text, encoding="utf-8")
        (args.output_dir / "model-f16.gguf").unlink(missing_ok=True)   # 16 GB intermediate
    manifest: dict[str, Any] = {"tag": args.tag, "mode": args.mode, "base": args.base_name,
                                "quant": args.quant if args.mode == "merged" else None,
                                "artifact": artifact.name, "artifact_sha256": _sha256(artifact)}
    run = args.adapter / "syrus_run.json"
    if run.is_file():
        manifest["training"] = json.loads(run.read_text())
    (args.output_dir / "export_manifest.json").write_text(json.dumps(manifest, indent=2, default=str))
    if text:
        print(f"\nDone. Copy model.gguf and Modelfile to the Ollama machine and run:\n"
              f"  ollama create {args.tag} -f Modelfile\n  syrus bench run --model {args.tag}")
    else:
        print(f"\nDone. Serve with: llama-server -m <base>.gguf --lora {artifact}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (subprocess.CalledProcessError, OSError, ValueError) as exc:
        sys.exit(f"error: {exc}")
