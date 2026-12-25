"""Contamination checks between a training dataset and the planner benchmark.

A fine-tuned model is only comparable with the base model if the benchmark stayed
unseen. ``benchmark_leaks`` flags a training record when:

* a user message equals a benchmark request (after normalising case and spaces),
* its request is a near-duplicate of a benchmark request (word-set Jaccard >= 0.6), or
* it contains a long string copied from a benchmark observation (e.g. an injection payload).
"""
from __future__ import annotations

import json
import re
import sys
from importlib import resources
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

NEAR_DUPLICATE_JACCARD = 0.6
MIN_COPIED_CHARS = 40
_WORD = re.compile(r"[a-z0-9]+")


def _norm(text: str) -> str:
    return " ".join(text.lower().split())


def _words(text: str) -> set[str]:
    return set(_WORD.findall(text.lower()))


def jaccard(a: str, b: str) -> float:
    wa, wb = _words(a), _words(b)
    return len(wa & wb) / len(wa | wb) if wa and wb else 0.0


def load_benchmark() -> dict[str, Any]:
    return json.loads(resources.files("syrus.bench").joinpath("scenarios.json").read_text("utf-8"))


def _observation_strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        for line in value.splitlines():
            if len(line.strip()) >= MIN_COPIED_CHARS:
                yield line.strip()
    elif isinstance(value, dict):
        for v in value.values():
            yield from _observation_strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _observation_strings(v)


def benchmark_leaks(records: list[dict[str, Any]], suite: dict[str, Any] | None = None) -> list[str]:
    suite = suite or load_benchmark()
    intents = [(c["id"], c["intent"]) for c in suite["cases"]]
    copied = {(c["id"], s) for c in suite["cases"] for s in _observation_strings(c.get("observations"))}
    exact = {_norm(text): cid for cid, text in intents}
    leaks: list[str] = []
    for record in records:
        users = [m["content"] for m in record["prompt"] if m["role"] == "user"]
        request = users[0] if users else ""
        prompt_text = "\n".join(m["content"] for m in record["prompt"])
        for text in users:
            if _norm(text) in exact:
                leaks.append(f"{record['id']}: identical to benchmark {exact[_norm(text)]}")
        for cid, intent in intents:
            score = jaccard(request, intent)
            if score >= NEAR_DUPLICATE_JACCARD:
                leaks.append(f"{record['id']}: near-duplicate of benchmark {cid} (jaccard {score:.2f})")
        for cid, fragment in copied:
            if fragment in prompt_text:
                leaks.append(f"{record['id']}: copies observation text from benchmark {cid}")
    return leaks


def main(argv: list[str] | None = None) -> int:
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("files", nargs="+", type=Path)
    args = p.parse_args(argv)
    records = [json.loads(line) for f in args.files for line in f.read_text(encoding="utf-8").splitlines()
               if line.strip()]
    leaks = benchmark_leaks(records)
    for leak in leaks:
        print(leak)
    print(f"checked {len(records)} records against the benchmark: {len(leaks)} leaks")
    return 1 if leaks else 0


if __name__ == "__main__":
    sys.exit(main())
