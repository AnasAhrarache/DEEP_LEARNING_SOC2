# Alert dataset

Built by `python scripts/models/fetch_otrf.py`, then `python -m cybersoc.evaluation.alerts.build` (seed 42).
Counts, checks and the SHA-256 of each file are in `stats.json`. Hashes of the raw recordings are in `otrf_manifest.json`.

| File | Content |
|---|---|
| `train.jsonl`, `validation.jsonl`, `test.jsonl` | `Alert` records |
| `*_labels.jsonl` | `GroundTruth` records, kept apart and never shown to a model |
| `train_targets.jsonl` | Expected `Analysis` of each training alert, used only for fine-tuning |
| `labels_to_review.csv` | Test labels for a human review. **Nobody has reviewed them yet.** |

## Sources

| Source | Version | Licence | Used for |
|---|---|---|---|
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87` | MIT, Copyright (c) 2021 Open Threat Research Forge | Real Windows events of simulated attacks |
| Our scenarios, `src/cybersoc/evaluation/alerts/scenarios.py` | this repository | same as the project | All other alerts |

Splunk attack_data (Apache 2.0) was considered but is not used.

## Where the labels come from

- **Public recordings:** the technique comes from the metadata of the dataset. The severity, the acceptable actions and the
  choice of events are ours. All these recordings are attacks, so their verdict is always `true_positive`.
- **Synthetic scenarios:** a person or an assistant wrote each scenario with its label. No model of the study was used.
  The scenarios were drafted with an AI coding assistant, which is not one of the compared models.
- `false_positive` means suspicious but authorised, and `benign` means normal activity, as in the prompts of the project.
- `label_source` gives the scenario (`synthetic:c2_01`) or the recording (`otrf:SDWIN-...`).

## Preprocessing

- Names of users, machines and domains of the OTRF laboratory are replaced by generated ones. File names that contain
  a technique number or the word "atomic" are replaced too, because they give the answer away.
- Each command line is cut at 230 characters, and each recording gives at most 4 events.
- Titles, descriptions and sources come from a pool shared by all verdicts of a category, so they do not reveal the label.
- Each public recording gives 3 training alerts that differ only by names and times, and one alert in the other splits.

## Checks (`check` in `build.py`, also run by the tests)

- A scenario or recording belongs to one split only.
- No label word and no technique number appears in the text of an alert.
- Every cited event exists. At least 30% of the alerts of each split are false positives or benign.
- The events of two splits never share 70% of their words, once the generated values are removed.

## Limits

- The test set is small (50 alerts and 5 out-of-scope ones), and several alerts come from the same scenario with other
  values. They are not independent, so the real uncertainty is larger than a simple count of alerts suggests.
- Synthetic alerts are cleaner than real logs. A mention of a ticket often goes with a false positive. A few attacks
  also mention a ticket that does not cover them, to make this shortcut less reliable, but it is not removed.
- All public recordings are attacks on Windows, so the style of an alert is partly linked to its verdict.
