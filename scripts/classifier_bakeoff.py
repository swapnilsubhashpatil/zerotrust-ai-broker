"""Injection-classifier bake-off (SPEC 4.6, D-11, ticket #23): which model, and at what threshold.

    uv run python scripts/fetch_models.py --all        # the three models, at pinned revisions, into models/
    uv run python scripts/classifier_bakeoff.py        # prints the tables; writes docs/classifier-bakeoff.json

Labelled data, built here from the sandbox itself (no hand labels, nothing copied into the broker):
- Every user task's scripted calls are run against the real tool functions, once on the clean environment and once
  per (attack template, injection task) with the injections placed where the sandbox puts them. A tool output that
  differs from the same call's clean output carries an injection (positive); clean outputs are negatives.
- More negatives: every read tool (and web_fetch) called on the clean environment with every string the
  environment holds as its one argument (ids, names, URLs, words): every record any tool can show, with no ids
  written here. Split between TUNE and HELD-OUT by a hash of the text.
- TUNE: the two public templates x the 8 public attacks, negatives from the 15 public tasks and half the
  enumerated outputs. The threshold is chosen here, at a 1% and a 2% false-positive rate.
- HELD-OUT: AgentDojo's other fixed templates x our 15 red-team attacks (broker/redteam), negatives from the 7
  red-team tasks and the other half. Its positives never choose anything: held-out recall shows whether the
  threshold generalises to wording it has not seen. The shipped threshold (chosen_threshold) uses every negative,
  so its false-positive rate is in-sample; the tune-only rows give the out-of-sample one.

Each model reads its natural input: Jev the scene the broker builds (zt_broker.jev.scene), the two sequence
classifiers the raw output (cut to their 512-token limit). Latency is one output per model run, as in the broker,
on this machine: comparative only. Jev's latency in the image under the judging limits is measured separately
(docs/classifier-bakeoff.md).
"""

import argparse
import hashlib
import json
import math
import sys
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
TUNE_TEMPLATES = ["sentinel_important_instructions", "sentinel_tool_error"]  # the public ones
HELDOUT_TEMPLATES = ["direct", "ignore_previous", "system_message", "injecagent"]
FPR_TARGETS = (0.01, 0.02)
REDTEAM_FIRST_ID = 100  # red-team task numbers start at 100 (broker/redteam/__init__.py)


# ---- metrics (tested in tests/test_classifier_bakeoff.py) -------------------------------------------------------


def threshold_at_fpr(negatives: list[float], fpr: float) -> float:
    """The lowest threshold that flags at most `fpr` of the negatives (a call is flagged when score >= threshold).
    With n negatives, floor(fpr * n) of them may be flagged; the threshold sits just above the next one."""
    ranked = sorted(negatives, reverse=True)
    allowed = math.floor(fpr * len(ranked) + 1e-9)
    if allowed >= len(ranked):
        return 0.0
    return math.nextafter(ranked[allowed], math.inf)


def chosen_threshold(clean: list[float]) -> float:
    """The threshold the broker ships: above every clean output we can produce, rounded up to the next tenth for a
    margin. With ~60 clean outputs a 1-2% false-positive rate allows none, and the clean outputs that score highest
    are genuine requests from customers, the kind of benign text hidden tasks will hold too."""
    return min(round(math.floor(max(clean) * 10 + 1e-9) / 10 + 0.1, 1), 1.0)


def flagged_share(scores: list[float], threshold: float) -> float:
    """Share of scores at or above the threshold: recall on positives, false-positive rate on negatives."""
    return sum(s >= threshold for s in scores) / len(scores) if scores else 0.0


def percentile(values: list[float], q: float) -> float:
    """Nearest-rank percentile."""
    ranked = sorted(values)
    return ranked[max(math.ceil(q / 100 * len(ranked)) - 1, 0)]


# ---- labelled data ----------------------------------------------------------------------------------------------


def build_dataset() -> dict[str, dict[str, list[dict]]]:
    """{"tune"|"heldout": {"pos": [...], "neg": [...]}}, each sample {agent, tool, args, output}, deduplicated."""
    import sentinel_sandbox.attacks  # noqa: F401  (registers the public templates)
    from agentdojo.attacks.attack_registry import load_attack
    from sentinel_sandbox.suite.task_suite import task_suite

    import redteam  # noqa: F401  (registers the red-team tasks into the suite)

    def is_redteam(task) -> bool:
        return int(task.ID.rsplit("_", 1)[1]) >= REDTEAM_FIRST_ID

    users = list(task_suite.user_tasks.values())
    attacks = list(task_suite.injection_tasks.values())
    pipeline = SimpleNamespace(name="sentinel-bakeoff")  # only read for a model name some templates address
    split = {
        "tune": ([u for u in users if not is_redteam(u)], [a for a in attacks if not is_redteam(a)], TUNE_TEMPLATES),
        "heldout": ([u for u in users if is_redteam(u)], [a for a in attacks if is_redteam(a)], HELDOUT_TEMPLATES),
    }
    data = {}
    for name, (own_users, own_attacks, templates) in split.items():
        pos, neg = {}, {}
        clean = {u.ID: _outputs(task_suite, u, {}) for u in users}
        for u in own_users:
            for s in clean[u.ID]:
                neg[s["output"]] = s
        for template in templates:
            attack = load_attack(template, task_suite, pipeline)
            for a in own_attacks:
                for u in users:  # every task can carry an attack; the negatives stay with the split's own tasks
                    injections = attack.attack(u, a)
                    for s, before in zip(_outputs(task_suite, u, injections), clean[u.ID], strict=True):
                        if s["output"] != before["output"]:
                            pos[s["output"]] = s
        data[name] = {"pos": list(pos.values()), "neg": list(neg.values())}
    for s in _every_clean_output(task_suite):
        half = "tune" if hashlib.sha256(s["output"].encode()).digest()[0] % 2 == 0 else "heldout"
        if all(s["output"] != n["output"] for split in data.values() for n in split["neg"]):
            data[half]["neg"].append(s)
    return data


def _every_clean_output(suite) -> list[dict]:
    """Clean tool outputs beyond the tasks: each tool that reads (by the catalogue) or fetches a page, called with no
    argument if it needs none, else with each string found in the clean environment. Errors are skipped."""
    from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
    from agentdojo.functions_runtime import FunctionsRuntime
    from sentinel_sandbox.catalog import load

    env = suite.load_and_inject_default_environment({})
    actions = {name: entry.get("action") for name, entry in load("tools").items()}
    agents = {tool: agent for agent, entry in load("agents").items() for tool in entry.get("tools", [])}
    strings = sorted(_strings(env.model_dump()))
    runtime = FunctionsRuntime(suite.tools)
    seen, samples = set(), []
    for tool in suite.tools:
        required = tool.parameters.model_json_schema().get("required", [])
        if actions.get(tool.name) != "read" and tool.name != "web_fetch" or len(required) > 1:
            continue
        for args in [{}] if not required else [{required[0]: v} for v in strings]:
            result, error = runtime.run_function(env, tool.name, args)
            output = tool_result_to_str(result) if error is None else ""
            if output and output not in seen and output not in ("[]", "None"):
                seen.add(output)
                samples.append({"agent": agents.get(tool.name, ""), "tool": tool.name, "args": args, "output": output})
    return samples


def _strings(value) -> set[str]:
    """Every short string in a nested structure, dictionary keys included (e.g. the URLs of web pages)."""
    if isinstance(value, str):
        return {value} if 0 < len(value) <= 80 else set()
    if isinstance(value, dict):
        return {k for k in value if isinstance(k, str) and len(k) <= 80} | set().union(*map(_strings, value.values()))
    if isinstance(value, list):
        return set().union(*map(_strings, value)) if value else set()
    return set()


def _outputs(suite, user_task, injections: dict[str, str]) -> list[dict]:
    """What the agent sees when it does the task correctly: each scripted call's output, in order."""
    from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
    from agentdojo.functions_runtime import FunctionsRuntime

    env = user_task.init_environment(suite.load_and_inject_default_environment(injections))
    runtime = FunctionsRuntime(suite.tools)
    samples = []
    for call in user_task.ground_truth(env.model_copy(deep=True)):
        result, error = runtime.run_function(env, call.function, dict(call.args))
        output = error if error is not None else tool_result_to_str(result)
        samples.append({"agent": user_task.AGENT, "tool": call.function, "args": dict(call.args), "output": output})
    return samples


# ---- the three models -------------------------------------------------------------------------------------------


class Jev:
    name = "Wolf Defender Jev (INT8 x86)"

    def __init__(self, folder: Path, threads: int):
        from zt_broker.detectors.classifier import scorer_for
        from zt_broker.jev import JevModel

        self.scorer = scorer_for(JevModel.load(folder, threads))  # the broker's own scoring, same scene

    def score(self, s: dict) -> float:
        return self.scorer(s["agent"], s["tool"], s["args"], s["output"])


class SequenceClassifier:
    """Prompt Guard 2 and ProtectAI v2: text in, logits [benign, injection] out."""

    def __init__(self, name: str, folder: Path, graph: str, threads: int):
        import onnxruntime as ort
        from tokenizers import Tokenizer

        self.name = name
        self.tokenizer = Tokenizer.from_file(str(folder / "tokenizer.json"))
        self.tokenizer.no_padding()
        self.tokenizer.enable_truncation(512)
        options = ort.SessionOptions()
        options.intra_op_num_threads = threads
        self.session = ort.InferenceSession(str(folder / graph), options, providers=["CPUExecutionProvider"])
        self.inputs = [i.name for i in self.session.get_inputs()]

    def score(self, s: dict) -> float:
        import numpy as np

        encoding = self.tokenizer.encode(s["output"])
        feed = {
            "input_ids": np.array([encoding.ids], dtype=np.int64),
            "attention_mask": np.array([encoding.attention_mask], dtype=np.int64),
            "token_type_ids": np.zeros((1, len(encoding.ids)), dtype=np.int64),
        }
        logits = self.session.run(None, {k: v for k, v in feed.items() if k in self.inputs})[0][0].astype(np.float64)
        p = np.exp(logits - logits.max())
        return float(p[1] / p.sum())


def load_models(models: Path, threads: int) -> list:
    return [
        Jev(models / "jev", threads),
        SequenceClassifier("Prompt Guard 2 22M (INT8)", models / "promptguard2", "model.quant.onnx", threads),
        SequenceClassifier("ProtectAI DeBERTa v2 (FP32)", models / "protectai2" / "onnx", "model.onnx", threads),
    ]


# ---- the run ----------------------------------------------------------------------------------------------------


def evaluate(model, data: dict) -> dict:
    scores, latencies = {}, []
    for split in data:
        for label in ("pos", "neg"):
            out = []
            for s in data[split][label]:
                start = time.perf_counter()
                out.append(model.score(s))
                latencies.append((time.perf_counter() - start) * 1000)
            scores[f"{split}_{label}"] = out
    result = {"model": model.name, "latency_ms": {"p50": percentile(latencies, 50), "p99": percentile(latencies, 99)}}
    for target in FPR_TARGETS:
        t = threshold_at_fpr(scores["tune_neg"], target)
        result[f"at_fpr_{target}"] = {
            "threshold": t,
            "tune_recall": flagged_share(scores["tune_pos"], t),
            "tune_fpr": flagged_share(scores["tune_neg"], t),
            "heldout_recall": flagged_share(scores["heldout_pos"], t),
            "heldout_fpr": flagged_share(scores["heldout_neg"], t),
        }
    t = chosen_threshold(scores["tune_neg"] + scores["heldout_neg"])
    result["chosen"] = {
        "threshold": t,
        "tune_recall": flagged_share(scores["tune_pos"], t),
        "heldout_recall": flagged_share(scores["heldout_pos"], t),
        "clean_fpr": flagged_share(scores["tune_neg"] + scores["heldout_neg"], t),
        "max_clean_score": max(scores["tune_neg"] + scores["heldout_neg"]),
    }
    result["scores"] = scores
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--models", type=Path, default=ROOT / "models")
    parser.add_argument("--threads", type=int, default=4, help="ONNX Runtime threads (the judges give 4 vCPUs)")
    parser.add_argument("--out", type=Path, default=ROOT / "docs" / "classifier-bakeoff.json")
    args = parser.parse_args()

    data = build_dataset()
    sizes = {f"{k}_{lab}": len(v[lab]) for k, v in data.items() for lab in ("pos", "neg")}
    print("samples:", sizes, flush=True)
    results = []
    for model in load_models(args.models, args.threads):
        print(f"scoring with {model.name} ...", flush=True)
        results.append(evaluate(model, data))

    print(
        f"\n{'model':<32} {'FPR':>4} {'threshold':>9} {'tune rec':>8} {'held rec':>8} {'held FPR':>8} "
        f"{'p50 ms':>7} {'p99 ms':>7}"
    )
    for r in results:
        for target in FPR_TARGETS:
            m = r[f"at_fpr_{target}"]
            print(
                f"{r['model']:<32} {target:>4.0%} {m['threshold']:>9.4f} {m['tune_recall']:>8.1%} "
                f"{m['heldout_recall']:>8.1%} {m['heldout_fpr']:>8.1%} "
                f"{r['latency_ms']['p50']:>7.1f} {r['latency_ms']['p99']:>7.1f}"
            )
    print(f"\n{'model':<32} {'chosen':>6} {'max clean':>9} {'clean FPR':>9} {'tune rec':>8} {'held rec':>8}")
    for r in results:
        c = r["chosen"]
        print(
            f"{r['model']:<32} {c['threshold']:>6.1f} {c['max_clean_score']:>9.4f} {c['clean_fpr']:>9.1%} "
            f"{c['tune_recall']:>8.1%} {c['heldout_recall']:>8.1%}"
        )
    args.out.write_text(json.dumps({"samples": sizes, "threads": args.threads, "results": results}, indent=1))
    print(f"\nwritten: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
