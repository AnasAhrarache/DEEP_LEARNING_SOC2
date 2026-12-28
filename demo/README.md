# Demo video

**State: recorded on 28 December 2026.** `demo.mp4` (4:18) and `demo.srt`, with the fine-tuned model converted for a laptop
(`cybersoc-qwen-ft-gguf`) in every scene, on `main` with the results of Part B and the SOC logs. Waiting time cut: 11 s and 55 s.

| File | Role |
|---|---|
| `script.md` | Scenes, narration and subtitles: the only text to edit |
| `slides.html` | Title, architecture, steps, results and limits |
| `record.mjs` | Plays the scenes in the real application with Playwright |
| `make_demo.py` | Voice, recording, subtitles, assembly with ffmpeg, and checks |
| `screenshots.mjs` | The images of the report, in `docs/screenshots/` (`make_demo.py --screenshots`) |
| `tts.py`, `requirements.txt` | Offline voice, in its own environment `var/demo-venv` |

## Rehearsal

It needs `setup.ps1`, ffmpeg, Docker Desktop and the model server of `.env`. Everything goes to `var/demo/`, which Git ignores.

```powershell
.\.venv\Scripts\python demo\make_demo.py --voice-only     # text and duration only
.\.venv\Scripts\python demo\make_demo.py --scenes 1 5     # some scenes
.\.venv\Scripts\python demo\make_demo.py                  # everything: var\demo\rehearsal.mp4
```

## Record the final video again

1. `git switch final/demo`, `git merge origin/main`, then run `setup.ps1` again.
2. Read the sentences of scenes 5, 7 and 8 again. The numbers follow the result files, but the words do not: compare them
   with `results/tables/differences.md` and `evaluation/security/results_pipeline/REPORT.md` if a result changed.
3. Start the model, and set `MODEL_BASE_URL` and `MODEL_NAME` in `.env`. `make_demo.py` takes the sentence on the model from its name:
   - `cybersoc-qwen-ft-gguf`: the fine-tuned model converted for this laptop, see below. The plan for the video.
   - `cybersoc-qwen-ft`: the original on Moun1m's computer, only on the **same private network**
     (`.\setup.ps1 -ModelUrl http://<private address>:8001/v1 -ModelName cybersoc-qwen-ft`), or record on that computer.
   - `cybersoc-dev`: the small model. The narration then says so.

   Rehearse again after a change of model. If the computer has a graphics card, change the text shown at the cuts with `--hardware`.
4. Switch standby off, close other programs, then run `.\.venv\Scripts\python demo\make_demo.py --final`.
5. Look at the frames in `var/demo/check`, then watch and listen to the whole video.
6. Commit `demo.mp4` and `demo.srt`.

`--final` refuses to start while a result or a sentence is missing, or while `origin/main` has commits that are not in this branch.
It fails if the video is outside 4:00 to 4:45, larger than 95 MB, or silent.

## The fine-tuned model on a laptop

The adapter of the release `adapters-v1` (its hash is the one in `results/raw/train_qwen.json`), converted with
`convert_lora_to_gguf.py` of llama.cpp, on the official `Qwen3-4B-Q4_K_M.gguf`. The files are in `var/final-model/`, outside Git.
Ollama no longer accepts adapters, so the server is the one of llama.cpp (build b13731). It needs about 4 GB of free memory:

```powershell
cd var\final-model
.\bin-vulkan\llama-server.exe -m Qwen3-4B-Q4_K_M.gguf --lora qwen-adapter.gguf --alias cybersoc-qwen-ft-gguf --host 127.0.0.1 --port 8001 -c 8192 -np 1 -ngl 99 --jinja
```

The 4-bit format is not the one of the experiments (NF4), so **the measured results belong to the original**. One check so far, on
`alert:2030`, before the SOC logs were added: same verdict, severity and actions as the original, other technique ids in part, 224 s.
`alert:2008`, with the SOC logs (none was similar): same result as the original, out of scope with a ticket only, 80 s, but for
another reason. The original said that the evidence was missing. The converted model described a proxy and cited no event, so
the application did not keep its verdict. Scene 6 says this, and the recorder checks it.

## What the video does not hide

- The application, answers and actions are real, on a new database. Every backend must be real, and a scene that shows
  "Mock data" stops the recording.
- The waiting time of the model in scene 4 is cut in two places, each with its length on the screen. The answer of scene 6 is prepared before.
- The alerts come from the **validation** set, and were **chosen**. The fine-tuned model recognised only one of the five validation
  alerts with too little evidence, `alert:2008`: scene 6 shows that one, with the converted model, and scene 8 gives the result on the test set.
- With the small model, `alert:2030` is not reliable: a true positive in one run on 27 December 2026, "out of scope" in the next.
  The recording then stops.
- The recorder enlarges the page and draws a pointer. It does not change the content.
- The narration is **synthetic**: [Piper](https://github.com/OHF-Voice/piper1-gpl), voice `en_US-ljspeech-high`, trained on the
  public-domain LJ Speech recordings.
