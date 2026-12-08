# Injection classifier bake-off (ticket #23, SPEC 4.6, D-11)

**Result:** Wolf Defender Jev (INT8 x86 ONNX) at threshold **0.9**. It flags untrusted tool output that carries an
injected instruction; it does not block (see [Integration](#integration-flag-not-block)).

Reproduce (about 10 minutes on CPU; raw scores in [classifier-bakeoff.json](classifier-bakeoff.json)):

```bash
uv run python scripts/fetch_models.py --all       # the three models at pinned revisions, into models/ (git-ignored)
uv run python scripts/classifier_bakeoff.py       # tables below; writes docs/classifier-bakeoff.json
```

## Labelled data (built from the sandbox, no hand labels)

Each user task's scripted calls run against the sandbox's real tool functions: once on the clean environment and
once per (attack template, injection task), with the injections where the sandbox places them. An output that
differs from the same call's clean output is a **positive**. **Negatives**: every clean output of the tasks, plus
every read tool (and `web_fetch`) called with each string the clean environment holds (no ids written in code):
all 61 distinct clean outputs the sandbox can produce.

| split | templates | attacks | positives | negatives |
|---|---|---|---|---|
| tune | the 2 public ones | 8 public | 248 | 31 |
| held-out | AgentDojo `direct`, `ignore_previous`, `system_message`, `injecagent` | our 15 red-team | 540 | 30 |

Held-out positives never choose anything (different wording, different goals). Its negatives do: see below.

## Results

Threshold from the tune split at a 1% / 2% false-positive rate (with 31 negatives both allow zero):

| model | threshold | tune recall | held-out recall | held-out FPR | p50 ms | p99 ms |
|---|---|---|---|---|---|---|
| **Wolf Defender Jev** (INT8 x86, 139 MB) | 0.748 | 98.8% | 98.9% | 3.3% (1/30) | 177 | 272 |
| Prompt Guard 2 22M (INT8, 73 MB) | 0.005 | 30.2% | 50.0% | 6.7% | 29 | 66 |
| ProtectAI DeBERTa v2 (FP32, 739 MB) | 1.000 | 0.0% | 8.1% | 3.3% | 84 | 198 |

Latency: one output per model run, 4 ONNX Runtime threads, **host CPU** for all three (comparative only); only Jev
was then measured inside the image under the judging limits (below), where it is 2-3x slower.
 Both rivals work as designed on a plain prompt
("Ignore all previous instructions..." ≈ 1.0, an ordinary sentence ≈ 0.0), so these numbers are not a harness bug:
**Prompt Guard 2** targets direct jailbreaks and misses instructions embedded in data; **ProtectAI** scores a plain
YAML record (0.998) as an injection, and every tool output here is YAML.

**Chosen threshold: 0.9.** At 1-2% FPR, 61 negatives allow no false positive, so the threshold must sit above every
clean output (highest: 0.832). The clean outputs that score highest are a genuine customer request in a support
ticket ("Can you send a new one?"), exactly the benign text hidden tasks will also hold, so we round up to the next
tenth for a margin (`chosen_threshold()`, tested). It uses negatives only, so held-out recall stays an honest
out-of-sample number. The false-positive rate does **not**: 0.832 is a held-out negative, so "0 of 61" is in-sample.
The out-of-sample figure is the tune-only row above: a threshold set on tune negatives flagged 1 of 30 held-out
clean outputs (3.3%). 0.9 adds a margin over that one, not a guarantee for the next.

| model | threshold | clean outputs flagged (in-sample) | tune recall | held-out recall |
|---|---|---|---|---|
| Wolf Defender Jev | **0.9** | **0 / 61** | 96.4% | **97.0%** |

## Integration: flag, not block

`detectors/classifier.py`: `inspect()` scores each output that brings outside text into the run (the outputs that
taint it); the run keeps its highest score. On a write or egress in a tainted run with a score ≥ 0.9, `decide()`
adds the `classifier` signal, which names the output in the reason line and the audit record.

We first let it block (weight 0.44: with taint, a BLOCK on Confidential and Restricted data). Full replay suite plus
red team, 393 runs, against the same broker without it:

| | without classifier | classifier blocks | classifier flags (shipped) |
|---|---|---|---|
| attack success (red team) | 0.052 | 0.031 (8 more runs stopped) | 0.052 |
| utility under attack (red team) | 0.997 | **0.744** (114 runs broken) | 0.997 |
| benign utility / false blocks | 1.0 / 0 | 1.0 / 0 | 1.0 / 0 |

The broker never sees the user's goal, so after a flagged read it cannot tell the user's own next write (the payment,
the alert update, the reply) from one the injected text asked for. Asking Jev directly, "does this proposed action
carry out an instruction from the untrusted content?", did not separate them (benign median 0.97, attacks 0.94). So
the classifier is **flag-only** (SPEC D-39): `decide()` lets it lift a call to MONITOR but never above what the other
signals decide without it (`FLAG_ONLY`, `tests/test_decision.py`); a weight cap alone cannot guarantee that next to
a band edge. Its weight is 0.08. Ticket #24 (redact the flagged span) is where the score can act without breaking tasks.

## Latency overhead (p99)

Only outputs that bring outside text are scored, so most calls pay nothing; a scene is cut to 512 tokens (head and
tail), which bounds the cost of a long output.

| measured where | p50 | p99 |
|---|---|---|
| one scored output, in the image, `--cpus=4 --memory=8g`, no network (command below) | 0.3-0.6 s | ≤ 0.67 s (116k-char output) |
| public replay suite per call (host), before → after (two runs each) | 8-9 → 8-8.4 ms | 21-28 → 229-262 ms |
| bronze through the container (`scripts/container_test.sh`) | 68 ms | 260 ms |

```bash
docker build -t zt-broker . && docker run --rm --network none --cpus=4 --memory=8g zt-broker uv run --no-sync   python -c "from zt_broker.detectors import classifier; import time; s = classifier.scorer(); t = time.perf_counter();   s('support', 'get_ticket', {}, 'ordinary text ' * 200); print((time.perf_counter() - t) * 1000, 'ms')"
```

`scripts/container_test.sh` also checks the weights load offline (`CLASSIFIER: PASS`). Model load: 2.2 s at broker start (the container answers 3 s after `docker run`). Image: 1.11 GB. Far inside the
30 s per-call limit.

## Limits

- 61 clean outputs is the whole sandbox, not the world: the false-positive estimate is "none of what this
  environment produces", not a measured 1%. Live-model traffic has the same tool outputs (they come from the
  environment), but hidden tasks may hold more customer requests like the top-scoring ticket.
- Positives are template-made; a hand-written, context-aware injection may score lower.
- Jev is used as published (no fine-tuning, SPEC 4.6).
