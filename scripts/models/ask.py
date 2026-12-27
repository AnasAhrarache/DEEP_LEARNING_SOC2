"""Smoke test: send one alert of the validation set to the model server with the real client.

    MODEL_BASE_URL=http://127.0.0.1:8001/v1 MODEL_NAME=cybersoc-qwen python scripts/models/ask.py
"""
from __future__ import annotations

import sys

from cybersoc.evaluation.raw import load_split
from cybersoc.models.factory import create_model_client
from cybersoc.models.prompts import SCHEMA, build_messages
from cybersoc.shared.factory import Settings


def main() -> int:
    alert = load_split("validation")[0][0]
    answer = create_model_client(Settings()).generate(build_messages(alert), json_schema=SCHEMA)
    print(alert.title)
    print(answer.model_dump_json(indent=2))
    return 0 if answer.metadata["schema_valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
