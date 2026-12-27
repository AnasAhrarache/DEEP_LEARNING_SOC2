# Demo video

**State: prepared, final video not recorded.** The narration uses the results of Part B. The recording waits until they are in `main`.

| File | Role |
|---|---|
| `script.md` | Scenes, narration and subtitles: the only text to edit |
| `slides.html` | Title, architecture, steps, results and limits |
| `record.mjs` | Plays the scenes in the real application with Playwright |
| `make_demo.py` | Voice, recording, subtitles, assembly with ffmpeg, and checks |
| `tts.py`, `requirements.txt` | Offline voice, in its own environment `var/demo-venv` |

## Rehearsal

It needs `setup.ps1`, ffmpeg, Docker Desktop and the model server of `.env`. Everything goes to `var/demo/`, which Git ignores.

```powershell
.\.venv\Scripts\python demo\make_demo.py --voice-only     # text and duration only
.\.venv\Scripts\python demo\make_demo.py --scenes 1 5     # some scenes
.\.venv\Scripts\python demo\make_demo.py                  # everything: var\demo\rehearsal.mp4
```

## Final video, after Part B is merged

1. `git switch final/demo`, `git merge origin/main`, then run `setup.ps1` again.
2. Read the sentences of scenes 5, 7 and 8 again. The numbers follow the result files, but the words do not: compare them
   with `results/tables/differences.md` and `evaluation/security/results_pipeline/REPORT.md` if a result changed.
3. Choose the model. With the fine-tuned model on Moun1m's computer, both computers must be on the **same private network**:
   `.\setup.ps1 -ModelUrl http://<private address>:8001/v1 -ModelName cybersoc-qwen-ft`. Otherwise record on that computer, or
   keep the small model: the narration then says so by itself. Rehearse again after a change of model. If the computer that
   records or serves the model has a graphics card, change the text shown at the cuts with `--hardware`.
4. Switch standby off, close other programs, then run `.\.venv\Scripts\python demo\make_demo.py --final`.
5. Look at the frames in `var/demo/check`, then watch and listen to the whole video.
6. Commit `demo.mp4` and `demo.srt`.

`--final` refuses to start while a result or a sentence is missing, or while `origin/main` has commits that are not in this branch.
It fails if the video is outside 4:00 to 4:45, larger than 95 MB, or silent.

## What the video does not hide

- The application, answers and actions are real, on a new database. Every backend must be real, and a scene that shows
  "Mock data" stops the recording.
- The waiting time of the model in scene 4 is cut, with its length on the screen. The answer of scene 6 is prepared before.
- The alerts come from the **validation** set. `alert:2030` was **chosen** because the small model handles it well: on the first
  six attacks that we tried on 27 December 2026, it gave a true positive with a containment action for two, and "out of
  scope" for four. The narration says that the alert was chosen.
- The recorder enlarges the page and draws a pointer. It does not change the content.
- The narration is **synthetic**: [Piper](https://github.com/OHF-Voice/piper1-gpl), voice `en_US-ljspeech-high`, trained on the
  public-domain LJ Speech recordings.
