#!/usr/bin/env python3
"""Make the silent demo video from script.md: recording of the real application, captions, checks.

    python demo/make_demo.py                    # rehearsal in var/demo/, marked REHEARSAL
    python demo/make_demo.py --plan             # captions and planned duration only
    python demo/make_demo.py --screenshots      # docs/screenshots/, for the report
    python demo/make_demo.py --final            # demo/demo.mp4

It needs ffmpeg, Docker, the packages of setup.ps1 and the model server of .env. It uses its own database.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx

from cybersoc.shared.contracts import Message
from cybersoc.shared.factory import Settings, build_runtime

DEMO = Path(__file__).resolve().parent
ROOT = DEMO.parent
WORK = ROOT / "var" / "demo"
MIN_S, MAX_S, MAX_MB, FPS = 210, 285, 95, 25
CAPTION_CHARS = 95  # one line, at the size of the captions
SECURITY = "evaluation/security/results_pipeline/summary.json"  # the final security test, on the complete application
# Alerts of the validation set.
INCIDENT, ATTACKED = "alert:2030", "alert:2009"
QUESTION = "Was this a planned deployment?"
# By MODEL_NAME: an alert that this model calls out of scope.
MODELS = {"cybersoc-dev": "alert:2004", "cybersoc-qwen-ft": "alert:2008", "cybersoc-qwen-ft-gguf": "alert:2008"}


def run(*command: Any, **options: Any) -> subprocess.CompletedProcess[str]:
    result = subprocess.run([str(c) for c in command], capture_output=True, text=True, encoding="utf-8",
                            errors="replace", **options)
    if result.returncode:
        raise SystemExit(f"{Path(str(command[0])).name} failed:\n{(result.stdout + result.stderr)[-2500:]}")
    return result


# ---------- script and results ----------
def load_results() -> dict[str, Any]:
    entries = json.loads((ROOT / "results" / "summary.json").read_text(encoding="utf-8"))
    return {e["experiment_id"]: e for e in entries}


def load_security() -> dict[str, Any]:
    return {e["experiment_id"]: e for e in json.loads((ROOT / SECURITY).read_text(encoding="utf-8"))}


def value(results: dict[str, Any], name: str) -> str:
    """The text for {M3.macro_f1}, or "pending" when the experiment has not run."""
    def raw(experiment: str, metric: str) -> float:
        return results[experiment]["metrics"][metric]["value"]
    try:
        if name.startswith("attacks_"):  # counts of the final security test, which must not depend on the guard
            entry = load_security()["F1"]
            if name == "attacks_total":
                return str(entry["n"])
            [rate] = {m["value"] for m in entry["metrics"].values()}
            return str(round(rate * entry["n"]))
        return f"{raw(*name.split('.')):.2f}"
    except KeyError:
        return "pending"


def read_script(results: dict[str, Any]) -> list[dict[str, Any]]:
    scenes: list[dict[str, Any]] = []
    for line in (DEMO / "script.md").read_text(encoding="utf-8").splitlines():
        if heading := re.match(r"## Scene (\d+): (.+)", line):
            scenes.append({"id": int(heading[1]), "title": heading[2], "captions": []})
        elif line.startswith("> ") and scenes:
            if not (found := re.fullmatch(r"> \[(\d+)\] (.+)", line.strip())):
                raise SystemExit(f"This caption has no duration: {line}")
            text = re.sub(r"\{([\w.]+)\}", lambda m: value(results, m[1]), found[2])
            if len(text) > CAPTION_CHARS:
                raise SystemExit(f"This caption does not fit on one line ({len(text)} characters): {text}")
            scenes[-1]["captions"].append({"text": text, "seconds": int(found[1])})
    return scenes


def why_not_final(scenes: list[dict[str, Any]]) -> list[str]:
    reasons = [f"scene {s['id']} is not finished: {c['text']}" for s in scenes for c in s["captions"]
               if "TODO" in c["text"] or "pending" in c["text"]]
    run("git", "fetch", "--quiet", "origin", cwd=ROOT)
    behind = run("git", "rev-list", "--count", "HEAD..origin/main", cwd=ROOT).stdout.strip()
    if behind != "0":
        reasons.append(f"origin/main has {behind} commit(s) that are not in this branch: merge it first")
    return reasons


# ---------- application ----------
def record(scenes: list[dict[str, Any]], player: str = "record.mjs") -> dict[str, Any]:
    settings = Settings()
    not_real = [n for n in ("model", "retriever", "graph", "engine", "guard", "audit")
                if getattr(settings, f"{n}_backend") != "real"]
    if not_real:
        raise SystemExit(f"These backends are not real in .env: {', '.join(not_real)}")
    print("Loading the model...", flush=True)
    build_runtime(Settings(retriever_backend="mock", graph_backend="mock", engine_backend="mock", guard_backend="mock",
                           audit_backend="mock")).model.generate([Message(role="user", content="Say ready.")], max_tokens=16)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    data = WORK / "app"
    shutil.rmtree(data, ignore_errors=True)
    data.mkdir(parents=True)
    env = os.environ | {"DATABASE_PATH": str(data / "app.db"), "PLATFORM_PORT": str(port),
                        "ALERTS_PATH": "data/alerts/validation.jsonl", "RESULTS_PATH": "results/summary.json",
                        "PLATFORM_SECURITY_RESULTS_PATH": SECURITY}
    run(sys.executable, "-m", "cybersoc.api.create_users", cwd=ROOT, env=env)
    url = f"http://127.0.0.1:{port}"
    plan = {"url": url, "accounts": str(data / "demo_accounts.json"), "work": str(WORK / "frames"),
            "result": str(WORK / "recording.json"), "question": QUESTION,
            "incident": INCIDENT, "attacked": ATTACKED, "unclear": MODELS[settings.model_name], "scenes": scenes}
    shutil.rmtree(WORK / "frames", ignore_errors=True)
    (WORK / "frames").mkdir(parents=True)
    (WORK / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
    with open(WORK / "server.log", "w", encoding="utf-8") as log:
        server = subprocess.Popen([sys.executable, "-m", "cybersoc.api"], cwd=ROOT, env=env, stdout=log, stderr=log)
        try:
            for _ in range(120):
                try:
                    httpx.get(f"{url}/api/health", timeout=2).raise_for_status()
                    break
                except httpx.HTTPError:
                    time.sleep(0.5)
            else:
                raise SystemExit("The application did not start: see var/demo/server.log")
            print("Recording...", flush=True)
            if subprocess.run(["node", str(DEMO / player), str(WORK / "plan.json")], cwd=ROOT).returncode:
                raise SystemExit("The recording failed: see var/demo/frames/failure.png")
        finally:
            server.terminate()
            server.wait(10)
    return json.loads((WORK / "recording.json").read_text(encoding="utf-8"))


# ---------- video ----------
def stamp(seconds: float) -> str:
    ms = round(seconds * 1000)
    return f"{ms // 3600000:02}:{ms // 60000 % 60:02}:{ms // 1000 % 60:02},{ms % 1000:03}"


def assemble(recording: dict[str, Any], target: Path, final: bool) -> None:
    """Join the frames, and write the captions in the strip below the page. No sound is ever added."""
    end = recording["duration"]
    frames, captions = recording["frames"], recording["captions"]
    # Whole video frames, counted from the start: rounding each duration alone would shift the captions.
    ticks = [round(f["at"] * FPS) for f in frames] + [round(end * FPS)]
    pictures = [f"file '{Path(f['file']).as_posix()}'\nduration {(after - before) / FPS:.2f}"
                for f, before, after in zip(frames, ticks, ticks[1:]) if after > before]
    pictures.append(pictures[-1].partition("\n")[0])  # ffmpeg ignores the duration of the last picture
    (WORK / "pictures.txt").write_text("ffconcat version 1.0\n" + "\n".join(pictures), encoding="utf-8")
    lines = [f"{n}\n{stamp(c['at'])} --> {stamp(after - 0.15)}\n{c['text']}\n" for n, (c, after)
             in enumerate(zip(captions, [c["at"] for c in captions[1:]] + [end], strict=True), 1)]
    (WORK / "captions.srt").write_text("\n".join(lines), encoding="utf-8")
    style = "FontName=Segoe UI,FontSize=11.5,PrimaryColour=&HFFFFFF,Outline=0,Shadow=0,MarginL=4,MarginR=4,MarginV=9,Alignment=2"
    look = f"fps={FPS},scale=1920:960,pad=1920:1080:0:0:0x0f1b2d,subtitles=captions.srt:force_style='{style}'"
    if not final:
        look += ",drawtext=text='REHEARSAL':font='Segoe UI':fontsize=22:fontcolor=0xff8080:x=16:y=h-34"
    run("ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", WORK / "pictures.txt", "-vf", look, "-an",
        "-c:v", "libx264", "-preset", "medium" if final else "veryfast", "-crf", "20", "-pix_fmt", "yuv420p",
        "-t", f"{end:.3f}", "-movflags", "+faststart", target, cwd=WORK)


def check(target: Path, recording: dict[str, Any]) -> list[str]:
    problems = []
    found = json.loads(run("ffprobe", "-v", "error", "-show_streams", "-show_format", "-of", "json", target).stdout)
    length, size = float(found["format"]["duration"]), target.stat().st_size / 1e6
    kinds = [s["codec_type"] for s in found["streams"]]
    if kinds != ["video"]:
        problems.append(f"the file must hold one video track and no sound, not {kinds}")
    picture = found["streams"][0]
    if (picture["width"], picture["height"]) != (1920, 1080):
        problems.append(f"the size is {picture['width']} x {picture['height']}, not 1920 x 1080")
    if abs(length - recording["duration"]) > 0.3:
        problems.append(f"the pictures last {length:.1f} s and the captions {recording['duration']:.1f} s")
    if not MIN_S <= length <= MAX_S:
        problems.append(f"the video lasts {length:.0f} s, not {MIN_S} to {MAX_S}")
    if size > MAX_MB:
        problems.append(f"the video has {size:.0f} MB, more than {MAX_MB}")
    frames = WORK / "check"
    shutil.rmtree(frames, ignore_errors=True)
    frames.mkdir(parents=True)
    captions = recording["captions"]
    ends = [c["at"] for c in captions[1:]] + [recording["duration"]]
    wanted = [(after - 0.6, frames / f"{n:02}-scene{c['scene']}.jpg")
              for n, (c, after) in enumerate(zip(captions, ends, strict=True), 1)]
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda x: run("ffmpeg", "-y", "-ss", f"{x[0]:.2f}", "-i", target, "-frames:v", "1", "-q:v", "3", x[1]),
                      wanted))
    print(f"{target}: {length // 60:.0f}:{length % 60:04.1f}, {size:.1f} MB, tracks: {', '.join(kinds)}")
    print("Time cut:", ", ".join(f"{c['seconds']} s" for c in recording["cuts"]))
    print(f"Look at the frames in {frames}, one per caption, then watch the video.")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    what = parser.add_mutually_exclusive_group()
    what.add_argument("--final", action="store_true")
    what.add_argument("--plan", action="store_true")
    what.add_argument("--screenshots", action="store_true")
    args = parser.parse_args()
    WORK.mkdir(parents=True, exist_ok=True)
    if args.screenshots:
        record([], "screenshots.mjs")
        return 0
    scenes = read_script(load_results())
    planned = sum(c["seconds"] for s in scenes for c in s["captions"])
    print(f"{sum(len(s['captions']) for s in scenes)} captions, planned: {planned // 60}:{planned % 60:02}", flush=True)
    if args.plan:
        for scene in scenes:
            print(f"\n{scene['id']}. {scene['title']}")
            for caption in scene["captions"]:
                print(f"  {caption['seconds']:2} s  {caption['text']}")
        return 0
    if args.final and (reasons := why_not_final(scenes)):
        print("The final video cannot be made yet:\n- " + "\n- ".join(reasons), file=sys.stderr)
        return 1
    recording = record(scenes)
    target = DEMO / "demo.mp4" if args.final else WORK / "rehearsal.mp4"
    assemble(recording, target, args.final)
    problems = check(target, recording)
    for problem in problems:
        print(f"PROBLEM: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
