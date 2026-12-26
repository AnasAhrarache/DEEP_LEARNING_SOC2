# Person 1 progress — Models & Evaluation

## Status on 26 December 2026: M1 to M4, K1, K2, S1 and S2 done; Kaggle and the pipeline experiments remain

## Phases

- [x] Dataset: 653 training, 55 validation and 55 test alerts, with contract and leakage checks
- [x] Model client, tested with a fake server
- [x] Server, training script and experiment scripts: all run on the GPU
- [x] Metrics, report command, charts, MLflow tracking
- [x] Pipeline runner for R1 to R4 and A1, tested on mocks
- [x] Kaggle kernel for P1 to P3: written, not yet run
- [x] Machine check (`scripts/models/machine_check.py`), then its result in the section document
- [x] Smoke test of the server with one real alert
- [x] M1 and M2, on the test and validation sets
- [x] Fine-tuning of both models, then M3 and M4
- [ ] P1, P2 and P3 on Kaggle
- [x] K1, K2, S1 and S2
- [x] Results and choice of the final model in the section document
- [ ] After the merge: R1 to R4 and A1

## Next step

Run P1 to P3 on Kaggle with `kaggle/build.py`. After the merge, run R1 to R4 and A1 with the fine-tuned Qwen (M3).

## Notes

- The Transformers server uses the same NF4 format as M1 to M4.
- `mlflow-skinny` replaces the complete MLflow in `requirements/models.txt`, because it is much smaller. Only the web
  page of MLflow needs the complete package.

- The adapters are only on the computer of Person 1, in `~/cybersoc-adapters` (133 MB). The others need a copy to use M3.
- If PyTorch no longer finds the card in WSL, `wsl --shutdown` in Windows and a new start of Ubuntu fix it.

## Contract requests

None.

## Needs human

- A Kaggle token, for P1 to P3
- A review of `data/alerts/labels_to_review.csv` by a person of the team
