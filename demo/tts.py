"""Speak each sentence with Piper, offline. Started by make_demo.py in the environment var/demo-venv."""
from __future__ import annotations

import json
import sys
import wave
from pathlib import Path

from piper import PiperVoice


def main() -> None:
    voice = PiperVoice.load(sys.argv[1])
    for item in json.loads(Path(sys.argv[2]).read_text(encoding="utf-8")):
        with wave.open(item["file"], "wb") as target:
            voice.synthesize_wav(item["text"], target)


if __name__ == "__main__":
    main()
