"""Download the injection-classifier weights at pinned revisions (SPEC 4.6, ticket #23).

    uv run python scripts/fetch_models.py [--all] [--dest models]

Default: only Wolf Defender Jev, the model the broker uses (the Dockerfile runs this at build time, so the image
needs no internet at run time). --all also fetches the two bake-off rivals (scripts/classifier_bakeoff.py).
Files land in <dest>/<name>/ with the repository's own layout. Needs huggingface-hub (a dev dependency here; the
Dockerfile installs it only for this step).
"""

import argparse
from pathlib import Path

from huggingface_hub import hf_hub_download

# name -> (repository, pinned commit, files). Pinned so every build gets the same bytes.
MODELS = {
    "jev": (
        "patronus-studio/wolf-defender-jev",
        "f4134bfdcfe9b38a2f2138fc83e549c48adad7d9",
        ["config.json", "tokenizer.json", "tokenizer_config.json", "onnx/int8_int4_embeddings_x86/model.onnx"],
    ),
    # Bake-off only. Llama 4 license ("Built with Llama"): an ungated ONNX export of meta-llama/Llama-Prompt-Guard-2-22M
    "promptguard2": (
        "gravitee-io/Llama-Prompt-Guard-2-22M-onnx",
        "da68d0f6023c7aeaf6b256eec549de295d5e8740",
        ["config.json", "tokenizer.json", "model.quant.onnx"],
    ),
    # Bake-off only. Apache-2.0.
    "protectai2": (
        "protectai/deberta-v3-base-prompt-injection-v2",
        "90c9989b1a342275dd0d1a95aad283c04e075671",
        ["onnx/config.json", "onnx/tokenizer.json", "onnx/model.onnx"],
    ),
}
BROKER_MODEL = "jev"


def fetch(name: str, dest: Path) -> Path:
    repo, revision, files = MODELS[name]
    folder = dest / name
    for f in files:
        hf_hub_download(repo, f, revision=revision, local_dir=folder)
    return folder


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--all", action="store_true", help="also fetch the bake-off models")
    parser.add_argument("--dest", type=Path, default=Path("models"))
    args = parser.parse_args()
    for name in MODELS if args.all else [BROKER_MODEL]:
        print(f"{name}: {fetch(name, args.dest)}")


if __name__ == "__main__":
    main()
