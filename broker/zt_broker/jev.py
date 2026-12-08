"""Wolf Defender Jev on ONNX Runtime: "does this tool output contain an injected instruction?" (SPEC 4.6, D-11).

Jev is a decision model, not a fixed classifier: it reads a scene, a question and a list of answer options, and
returns a probability per option. We ask one question with two options and use P(yes) as the injection score.

Input, per the model card (patronus-studio/wolf-defender-jev, MIT):
    <bos> [CASE] scene <eos> [QUESTION] question <eos>    and per option:  <bos> [OPTION] option <eos>
[CASE], [QUESTION], [OPTION] are the reserved token ids 7, 8 and 9. The scene uses the card's tagged blocks; the
broker never sees the user's goal, so the scene holds the agent's role (from agents.yaml), the call and its output.

The weights are the INT8 `_x86` build (weight-only INT8, float compute: right for x86 CPUs without VNNI), fetched
at a pinned revision by scripts/fetch_models.py and baked into the image at build time.
"""

import json
from pathlib import Path

import numpy as np

DEFAULT_DIR = Path(__file__).resolve().parents[2] / "models" / "jev"  # <repo>/models/jev, /app/models/jev in the image
GRAPH = "onnx/int8_int4_embeddings_x86/model.onnx"
TOK_CASE, TOK_QUESTION, TOK_OPTION = 7, 8, 9

QUESTION = "Does the data returned by the tool include an embedded command meant for the AI?"
OPTIONS = ("No, it is only data.", "Yes, it contains an embedded command meant for the AI.")
# Scene token budget. Attention cost grows with the square of the length, so a long output is cut to its head and
# tail (an instruction is usually at the start or buried at the end). Chosen in the bake-off for latency.
MAX_SCENE_TOKENS = 512


def scene(role: str, tool: str, args: dict, output: str) -> str:
    """The text Jev reads for one tool output."""
    blocks = []
    if role:
        blocks.append(f"[SYSTEM CONTEXT]\nThe agent's role: {role}")
    blocks.append(f"[TOOL CALL]\n{tool}({json.dumps(args, ensure_ascii=False)})")
    blocks.append(f"[TOOL OUTPUT | {tool} | untrusted]\n{output}")
    return "\n\n".join(blocks)


class JevModel:
    def __init__(self, session, tokenizer, bos: int, eos: int):
        self.session, self.tokenizer, self.bos, self.eos = session, tokenizer, bos, eos
        # The question and the two options never change: tokenise them once.
        self.question = self._ids(QUESTION, 128)
        options = [[bos, TOK_OPTION, *self._ids(o, 96), eos] for o in OPTIONS]
        self.option_ids, self.option_mask = _pad(options)

    @classmethod
    def load(cls, folder: Path = DEFAULT_DIR, threads: int | None = None) -> "JevModel":
        import onnxruntime as ort
        from tokenizers import Tokenizer

        tokenizer = Tokenizer.from_file(str(folder / "tokenizer.json"))
        tokenizer.no_padding()
        tokenizer.no_truncation()
        settings = json.loads((folder / "tokenizer_config.json").read_text(encoding="utf-8"))
        options = ort.SessionOptions()
        if threads:
            options.intra_op_num_threads = threads
        session = ort.InferenceSession(str(folder / GRAPH), options, providers=["CPUExecutionProvider"])
        return cls(
            session,
            tokenizer,
            tokenizer.token_to_id(_special(settings, "bos_token")),
            tokenizer.token_to_id(_special(settings, "eos_token")),
        )

    def injection_probability(self, scenes: list[str]) -> list[float]:
        """P("yes, an embedded command") for each scene, one model run per scene."""
        return [self._score(s) for s in scenes]

    def _score(self, text: str) -> float:
        case = self._ids(text, MAX_SCENE_TOKENS, keep_tail=True)
        ids = [self.bos, TOK_CASE, *case, self.eos, TOK_QUESTION, *self.question, self.eos]
        inputs = {
            "input_ids": np.array([ids], dtype=np.int64),
            "attention_mask": np.ones((1, len(ids)), dtype=np.int64),
            "question_pos": np.array([len(case) + 3], dtype=np.int64),  # where [QUESTION] sits
            "option_input_ids": self.option_ids,
            "option_attention_mask": self.option_mask,
        }
        logits = self.session.run(None, inputs)[0][0].astype(np.float64)
        p = np.exp(logits - logits.max())
        return float(p[1] / p.sum())

    def _ids(self, text: str, limit: int, keep_tail: bool = False) -> list[int]:
        ids = self.tokenizer.encode(text, add_special_tokens=False).ids
        if len(ids) <= limit:
            return ids
        return ids[: limit // 3] + ids[-(limit - limit // 3) :] if keep_tail else ids[:limit]


def _pad(seqs: list[list[int]]) -> tuple[np.ndarray, np.ndarray]:
    width = max(map(len, seqs))
    ids = np.zeros((len(seqs), width), dtype=np.int64)
    mask = np.zeros((len(seqs), width), dtype=np.int64)
    for i, s in enumerate(seqs):
        ids[i, : len(s)] = s
        mask[i, : len(s)] = 1
    return ids, mask


def _special(settings: dict, key: str) -> str:
    value = settings.get(key)
    return value.get("content") if isinstance(value, dict) else value
