# Person 1 progress — Models & Evaluation

## Status on 25 December 2026: code ready, no GPU experiment run yet

## Phases

- [x] Dataset: 653 training, 55 validation and 55 test alerts, with contract and leakage checks
- [x] Model client, tested with a fake server
- [x] Server, training script and experiment scripts: written and tested with a fake model, **not yet run on the GPU**
- [x] Metrics, report command, charts, MLflow tracking
- [x] Pipeline runner for R1 to R4 and A1, tested on mocks
- [x] Kaggle kernel for P1 to P3: written, not yet run
- [ ] Machine check (`scripts/models/machine_check.py`), then its result in the section document
- [ ] Smoke test of the server with one real alert
- [ ] M1 and M2, on the test and validation sets
- [ ] Fine-tuning of both models, then M3 and M4
- [ ] P1, P2 and P3 on Kaggle
- [ ] K1, K2, S1 and S2
- [ ] Results and choice of the final model in the section document
- [ ] After the merge: R1 to R4 and A1

## Next step

The GPU libraries and the three models are downloaded on another computer and come on a USB drive. When they arrive:
install `requirements/models-gpu.txt` in its own environment, then follow the list above in order.

## Notes

- The Transformers server uses the same NF4 format as M1 to M4.
- `mlflow-skinny` replaces the complete MLflow in `requirements/models.txt`, because it is much smaller. Only the web
  page of MLflow needs the complete package.

## Contract requests

None.

## Needs human

- The USB drive with the models and the GPU libraries
- Write access to the GitHub repository, and the sign-in inside Ubuntu
- A Kaggle token, for P1 to P3
- A review of `data/alerts/labels_to_review.csv` by a person of the team
