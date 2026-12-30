#!/usr/bin/env python3
"""Make the demo video from script.md: voice, recording of the real application, subtitles, checks.

    python demo/make_demo.py                    # rehearsal in var/demo/, marked REHEARSAL
    python demo/make_demo.py --voice-only       # voice and duration only, about one minute
    python demo/make_demo.py --scenes 1 5       # rehearse some scenes
    python demo/make_demo.py --screenshots      # docs/screenshots/, for the report
    python demo/make_demo.py --final            # demo/demo.mp4, only after Part B is merged

It needs ffmpeg, Docker, the packages of setup.ps1 and the model server of .env. It uses its own database.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
import venv
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx

from cybersoc.evaluation.raw import load_split
from cybersoc.shared.contracts import Message
from cybersoc.shared.factory import Settings, build_runtime

DEMO = Path(__file__).resolve().parent
ROOT = DEMO.parent
WORK = ROOT / "var" / "demo"
VOICE_URL = "https://huggingface.co/rhasspy/piper-voices/resolve/main/en/en_US/ljspeech/high/"
VOICE = "en_US-ljspeech-high.onnx"
GAP, TAIL, LEAD = 0.35, 0.9, 0.5  # seconds between sentences, and at the end and start of a scene
MIN_S, MAX_S, MAX_MB = 240, 285, 95
PIPELINE = ("R1", "R2", "R3", "R4", "A1")
# Alerts of the validation set.
INCIDENT, ATTACKED = "alert:2030", "alert:2009"
SMALL_MODEL = ("Our final model needs a graphics card, so this laptop uses a smaller development model, "
               "which often finds no verdict. We chose an alert that it handles well.")
FINAL_MODEL = "It uses our final model, the fine-tuned Qwen."
CONVERTED_MODEL = "It uses our final model, the fine-tuned Qwen, converted to run on this laptop."
# By MODEL_NAME: the sentence on the model, and an alert that this model calls out of scope.
MODELS = {"cybersoc-dev": (SMALL_MODEL, "alert:2004"), "cybersoc-qwen-ft": (FINAL_MODEL, "alert:2008"),
          "cybersoc-qwen-ft-gguf": (CONVERTED_MODEL, "alert:2008")}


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
    file = ROOT / "evaluation" / "security" / "results_pipeline" / "summary.json"
    return {e["experiment_id"]: e for e in json.loads(file.read_text(encoding="utf-8"))}


def value(results: dict[str, Any], name: str) -> str:
    """The text for {M3.macro_f1}, or "pending" when the experiment has not run."""
    def raw(experiment: str, metric: str) -> float:
        return results[experiment]["metrics"][metric]["value"]
    try:
        if name == "model_sentence":
            return MODELS[Settings().model_name][0]
        if name == "int4_memory_saving":
            return f"{100 * (1 - raw('P3', 'peak_gpu_mb') / raw('P1', 'peak_gpu_mb')):.0f}"
        if name.startswith("attacks_"):  # counts of the final security test, guard on
            entry = load_security()["F11" if name == "attacks_noticed" else "F1"]
            if name == "attacks_total":
                return str(entry["n"])
            [rate] = [m["value"] for key, m in entry["metrics"].items() if key.endswith("guard_on")]
            return str(round(rate * entry["n"]))
        if name.startswith("unclear_"):  # test alerts with too little evidence
            unclear = sum(truth.out_of_scope for truth in load_split("test")[1].values())
            return str(unclear if name == "unclear_total" else round(raw("R4", "out_of_scope_recognised") * unclear))
        if name == "kv_speedup":
            return f"{raw('K1', 'tokens_per_s') / raw('K2', 'tokens_per_s'):.1f}"
        return f"{raw(*name.split('.')):.2f}"
    except KeyError:
        return "pending"


def read_script(results: dict[str, Any]) -> list[dict[str, Any]]:
    scenes: list[dict[str, Any]] = []
    for line in (DEMO / "script.md").read_text(encoding="utf-8").splitlines():
        if heading := re.match(r"## Scene (\d+): (.+)", line):
            scenes.append({"id": int(heading[1]), "title": heading[2], "lines": []})
        elif line.startswith("> ") and scenes:
            scenes[-1]["lines"].append(re.sub(r"\{([\w.]+)\}", lambda m: value(results, m[1]), line[2:].strip()))
    return scenes


def why_not_final(scenes: list[dict[str, Any]], results: dict[str, Any]) -> list[str]:
    reasons = [f"scene {s['id']} is not finished: {t}" for s in scenes for t in s["lines"] if "TODO" in t or "pending" in t]
    reasons += [f"experiment {i} is {results[i]['status']} in results/summary.json" for i in PIPELINE
                if results[i]["status"] != "completed"]
    run("git", "fetch", "--quiet", "origin", cwd=ROOT)
    behind = run("git", "rev-list", "--count", "HEAD..origin/main", cwd=ROOT).stdout.strip()
    if behind != "0":
        reasons.append(f"origin/main has {behind} commit(s) that are not in this branch: merge it first")
    return reasons


def result_tables(results: dict[str, Any]) -> str:
    def cell(experiment: str, metric: str) -> str:
        found = results[experiment]["metrics"].get(metric)
        if not found:  # a completed experiment without retrieval has no recall
            return "n/a" if results[experiment]["status"] == "completed" else "pending"
        interval = "" if found["ci_low"] is None else f" [{found['ci_low']:.2f}, {found['ci_high']:.2f}]"
        return f"{found['value']:.2f}{interval}"

    def table(title: str, experiments: tuple[str, ...], metrics: dict[str, str]) -> str:
        rows = "".join(f"<tr><td>{html.escape(results[e]['label'])}</td>"
                       + "".join(f"<td class=n>{cell(e, m)}</td>" for m in metrics) + "</tr>" for e in experiments)
        return f"<table><tr><th>{title}</th>{''.join(f'<th>{t}</th>' for t in metrics.values())}</tr>{rows}</table>"

    return (table("Models, on 55 test alerts", ("M1", "M3"), {"macro_f1": "Macro F1", "accuracy": "Accuracy"})
            + table("Complete application", PIPELINE, {"macro_f1": "Macro F1", "action_correctness": "Correct action",
                                                         "recall_at_k": "Recall of documents"}))


# ---------- voice ----------
def speak(scenes: list[dict[str, Any]]) -> None:
    """Fill the cues (text, start, end) and the duration of each scene. A sentence is spoken again only if it changed."""
    python = WORK.parent / "demo-venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not python.exists():
        print("Installing the voice in var/demo-venv, once...")
        venv.create(python.parents[1], with_pip=True)
        run(python, "-m", "pip", "install", "--quiet", "-r", DEMO / "requirements.txt")
    model = python.parents[1] / VOICE
    for name in (f"{VOICE}.json", VOICE):
        if not (target := model.with_name(name)).exists():
            print(f"Downloading {name}...")
            urllib.request.urlretrieve(VOICE_URL + name, target.with_suffix(".part"))
            target.with_suffix(".part").replace(target)
    folder = WORK / "voice"
    folder.mkdir(parents=True, exist_ok=True)
    wanted = {t: folder / f"{hashlib.sha256(t.encode()).hexdigest()[:16]}.wav" for s in scenes for t in s["lines"]}
    if missing := [{"text": spoken(t), "file": str(f)} for t, f in wanted.items() if not f.exists()]:
        (folder / "todo.json").write_text(json.dumps(missing), encoding="utf-8")
        run(python, DEMO / "tts.py", model, folder / "todo.json")
    for scene in scenes:
        clock, scene["cues"] = LEAD, []
        for text in scene["lines"]:
            length = duration(wanted[text])
            scene["cues"].append({"text": text, "file": str(wanted[text]), "start": clock, "end": clock + length})
            clock += length + GAP
        scene["duration"] = clock - GAP + TAIL


def spoken(text: str) -> str:
    """How the voice should read some names. The subtitles keep the normal spelling."""
    for written, said in {"SITBD": "S I T B D", "ATT&CK": "attack", "QLoRA": "Q Lora", "Qwen": "Kwen",
                          "CyberSOC AI": "Cyber sock A I"}.items():
        text = text.replace(written, said)
    return text


def duration(file: Path) -> float:
    return float(run("ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", file).stdout)


# ---------- application ----------
def record(scenes: list[dict[str, Any]], results: dict[str, Any], hardware: str,
           player: str = "record.mjs") -> list[dict[str, Any]]:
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
                        "ALERTS_PATH": "data/alerts/validation.jsonl", "RESULTS_PATH": "results/summary.json"}
    run(sys.executable, "-m", "cybersoc.api.create_users", cwd=ROOT, env=env)
    url = f"http://127.0.0.1:{port}"
    plan = {"url": url, "accounts": str(data / "demo_accounts.json"), "work": str(WORK / "frames"),
            "result": str(WORK / "recording.json"), "hardware": hardware, "tables": result_tables(results),
            "incident": INCIDENT, "attacked": ATTACKED, "unclear": MODELS[settings.model_name][1], "scenes": scenes}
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


def assemble(scenes: list[dict[str, Any]], recording: list[dict[str, Any]], target: Path, final: bool) -> None:
    pictures, sounds, offset, n = [], [], 0.0, 0
    subtitles = []
    for scene, seen in zip(scenes, recording, strict=True):
        ends = [f["at"] for f in seen["frames"][1:]] + [seen["duration"]]
        for frame, end in zip(seen["frames"], ends, strict=True):
            if end > frame["at"]:
                pictures.append(f"file '{Path(frame['file']).as_posix()}'\nduration {end - frame['at']:.4f}")
        for cue in scene["cues"]:
            n += 1
            sounds.append((cue["file"], offset + cue["start"]))
            subtitles.append(f"{n}\n{stamp(offset + cue['start'])} --> {stamp(offset + cue['end'] + 0.2)}\n{cue['text']}\n")
        offset += seen["duration"]
    (WORK / "pictures.txt").write_text("ffconcat version 1.0\n" + "\n".join(pictures), encoding="utf-8")
    target.with_suffix(".srt").write_text("\n".join(subtitles), encoding="utf-8")
    shutil.copy(target.with_suffix(".srt"), WORK / "burn.srt")
    inputs = [x for file, _ in sounds for x in ("-i", file)]
    delays = "".join(f"[{i}]aresample=48000,adelay={round(start * 1000)}:all=1[a{i}];" for i, (_, start) in enumerate(sounds))
    mixed = "".join(f"[a{i}]" for i in range(len(sounds)))
    (WORK / "sound.txt").write_text(f"{delays}{mixed}amix=inputs={len(sounds)}:normalize=0,loudnorm=I=-16:TP=-1.5,"
                                    f"aresample=48000,apad=whole_dur={offset:.3f}[out]", encoding="utf-8")
    run("ffmpeg", "-y", *inputs, "-/filter_complex", WORK / "sound.txt", "-map", "[out]", "-t", f"{offset:.3f}", WORK / "sound.wav")
    style = "FontName=Segoe UI,FontSize=11,PrimaryColour=&HFFFFFF,Outline=0,Shadow=0,MarginV=6,Alignment=2"
    look = f"fps=25,scale=1920:960,pad=1920:1080:0:0:0x0f1b2d,subtitles=burn.srt:force_style='{style}'"
    if not final:
        look += ",drawtext=text='REHEARSAL':font='Segoe UI':fontsize=30:fontcolor=0xff8080:x=24:y=h-60"
    run("ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", WORK / "pictures.txt", "-i", WORK / "sound.wav", "-vf", look,
        "-c:v", "libx264", "-preset", "medium" if final else "veryfast", "-crf", "20", "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "160k",
        "-t", f"{offset:.3f}", "-movflags", "+faststart", target, cwd=WORK)


def check(target: Path, scenes: list[dict[str, Any]], recording: list[dict[str, Any]], complete: bool) -> list[str]:
    problems = []
    length, size = duration(target), target.stat().st_size / 1e6
    if complete and not MIN_S <= length <= MAX_S:
        problems.append(f"the video lasts {length:.0f} s, not {MIN_S} to {MAX_S}")
    if size > MAX_MB:
        problems.append(f"the video has {size:.0f} MB, more than {MAX_MB}")
    sound = run("ffmpeg", "-i", target, "-af", "volumedetect", "-vn", "-f", "null", "-").stderr
    level = float(re.search(r"mean_volume: (-?[\d.]+)", sound)[1])
    if not -30 < level < -10:
        problems.append(f"the mean volume is {level} dB")
    frames = WORK / "check"
    shutil.rmtree(frames, ignore_errors=True)
    frames.mkdir(parents=True)
    offset, wanted = 0.0, []
    for scene, seen in zip(scenes, recording, strict=True):
        moments = [(c["start"] + c["end"]) / 2 for c in scene["cues"]] + [c["at"] + 1 for c in seen["cuts"]]
        wanted += [(offset + moment, frames / f"scene{scene['id']}-{moment:05.1f}.jpg") for moment in moments]
        offset += seen["duration"]
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda x: run("ffmpeg", "-y", "-ss", f"{x[0]:.2f}", "-i", target, "-frames:v", "1", "-q:v", "3", x[1]),
                      wanted))
    print(f"{target}: {length // 60:.0f}:{length % 60:04.1f}, {size:.1f} MB, mean volume {level} dB")
    print(f"Look at the frames in {frames}, then watch the video.")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--final", action="store_true")
    parser.add_argument("--voice-only", action="store_true")
    parser.add_argument("--screenshots", action="store_true")
    parser.add_argument("--scenes", nargs="+", type=int)
    parser.add_argument("--hardware", default="This laptop only has integrated graphics.", help="shown where waiting time is cut")
    args = parser.parse_args()
    if args.final and (args.scenes or args.voice_only or args.screenshots):
        parser.error("--final makes the complete video")
    results = load_results()
    if args.screenshots:
        WORK.mkdir(parents=True, exist_ok=True)
        record([], results, args.hardware, "screenshots.mjs")
        return 0
    scenes = read_script(results)
    if args.final and (reasons := why_not_final(scenes, results)):
        print("The final video cannot be made yet:\n- " + "\n- ".join(reasons), file=sys.stderr)
        return 1
    if args.scenes:
        scenes = [s for s in scenes if s["id"] in args.scenes]
    WORK.mkdir(parents=True, exist_ok=True)
    speak(scenes)
    for s in scenes:
        print(f"scene {s['id']}, {s['title']}: {s['duration']:.1f} s")
    total = sum(s["duration"] for s in scenes)
    print(f"voice in total: {total // 60:.0f}:{total % 60:04.1f}", flush=True)
    if args.voice_only:
        return 0
    recording = record(scenes, results, args.hardware)
    target = DEMO / "demo.mp4" if args.final else WORK / "rehearsal.mp4"
    assemble(scenes, recording, target, args.final)
    problems = check(target, scenes, recording, complete=not args.scenes)
    for problem in problems:
        print(f"PROBLEM: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
