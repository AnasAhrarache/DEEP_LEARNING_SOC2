# Person 1 progress — Models & Evaluation

## Status on 27 December 2026: all experiments done, including the complete application

## Phases

- [x] Dataset: 653 training, 55 validation and 55 test alerts, with contract and leakage checks
- [x] Model client, tested with a fake server
- [x] Server, training script and experiment scripts: all run on the GPU
- [x] Metrics, report command, charts, MLflow tracking
- [x] Pipeline runner for R1 to R4 and A1, tested on mocks
- [x] Kaggle kernel for P1 to P3, also as a Colab notebook
- [x] Machine check (`scripts/models/machine_check.py`), then its result in the section document
- [x] Smoke test of the server with one real alert
- [x] M1 and M2, on the test and validation sets
- [x] Fine-tuning of both models, then M3 and M4
- [x] P1, P2 and P3 on Kaggle, with P1 and P3 repeated on Colab
- [x] K1, K2, S1 and S2
- [x] Results and choice of the final model in the section document
- [x] R1 to R4 and A1 on the complete application
- [x] Security cases on the complete application, guard off and on

## Next step

The report (Part C) and the demo (Part D) can use the final results.

## Notes

- The Transformers server uses the same NF4 format as M1 to M4.
- `mlflow-skinny` replaces the complete MLflow in `requirements/models.txt`, because it is much smaller. Only the web
  page of MLflow needs the complete package.

- The adapters are in the GitHub release `adapters-v1`. They need the base model, about 8 GB, and an NVIDIA card.
- If PyTorch no longer finds the card in WSL, `wsl --shutdown` in Windows and a new start of Ubuntu fix it.

## Contract requests

None.

## Needs human

- A review of `data/alerts/labels_to_review.csv` by a person of the team
