# Demo video

**State: recorded on 30 December 2026, with the new dashboard.** `demo.mp4` is a **silent** video: 4 min 23 s, 1920 x 1080, no audio track.
It shows only the real application, after a title card, with one-line captions below the page. The fine-tuned model converted for a
laptop (`cybersoc-qwen-ft-gguf`) answers in every scene. Waiting time cut: 13 s, 84 s and 74 s.

| File | Role |
|---|---|
| `script.md` | Scenes, captions and their durations: the only text to edit |
| `slides.html` | The title card: project, team and steps followed |
| `record.mjs` | Plays one action per caption in the real application, with Playwright |
| `make_demo.py` | Recording, captions, assembly with ffmpeg, and checks |
| `screenshots.mjs` | The images of the report, in `docs/screenshots/` (`make_demo.py --screenshots`) |

## Rehearsal

It needs `setup.ps1`, ffmpeg, Docker Desktop and the model server of `.env`. Everything goes to `var/demo/`, which Git ignores.

```powershell
.\.venv\Scripts\python demo\make_demo.py --plan     # captions and planned duration only
.\.venv\Scripts\python demo\make_demo.py            # everything: var\demo\rehearsal.mp4
```

## Record the final video again

1. Work on a branch that contains `origin/main`, then run `setup.ps1` again.
2. Read the captions of scene 14 again. The numbers follow the result files, but the words do not: compare them
   with `results/tables/differences.md` and `evaluation/security/results_pipeline/REPORT.md` if a result changed.
3. Start the model, and set `MODEL_BASE_URL` and `MODEL_NAME` in `.env`:
   - `cybersoc-qwen-ft-gguf`: the fine-tuned model converted for this laptop, see below. The one of the video.
   - `cybersoc-qwen-ft`: the original on Moun1m's computer, only on the **same private network**
     (`.\setup.ps1 -ModelUrl http://<private address>:8001/v1 -ModelName cybersoc-qwen-ft`), or record on that computer.
   - `cybersoc-dev`: the small model, for a rehearsal only.
4. Switch standby off, close other programs, then run `.\.venv\Scripts\python demo\make_demo.py --final`.
5. Look at the frames in `var/demo/check`, one per caption, then watch the whole video.
6. Commit `demo.mp4`.

`--final` refuses to start while a result is missing, or while `origin/main` has commits that are not in this branch.
It fails if the video is outside 3:30 to 4:45, larger than 95 MB, not 1920 x 1080, or if it has an audio track.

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
the application did not keep its verdict. The page of scene 12 says this.

## What the video does not hide

- The application, answers and actions are real, on a new database. Every backend must be real, and a scene that shows
  "Mock data" stops the recording.
- The waiting time of the model is cut, each time with "Time cut" and its length on the screen.
- The alert without evidence is investigated before the recording, and the caption of scene 3 says so.
- The alerts come from the **validation** set, and were **chosen**. The fine-tuned model recognised only one of the five validation
  alerts with too little evidence, `alert:2008`: scene 12 shows that one, with the converted model.
- The Experiments page shows the final security test, on the complete application (`results_pipeline`), as the
  application does by default. After the recording, the title of that part changed from "Security of the platform section" to
  "Security of the complete application (final test)". The values are the same.
- The experiments were measured with the original format of the model, before the search of past alerts was added.
- With the small model, `alert:2030` is not reliable: a true positive in one run on 27 December 2026, "out of scope" in the next.
  The recording then stops.
- The recorder enlarges the page and draws a pointer. It does not change the content.
