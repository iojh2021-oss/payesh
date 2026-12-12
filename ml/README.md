# On-device machine-learning model

Offline malware classifier for APKs. Trained here, run on the phone (`AvMl.kt`, `MlModel.kt`, `MlFeatures.kt`).

* **Features** (`vocab.py`, `features.py`): which API / class / path / packer / C2 markers occur in the DEX files, which permissions
  and intent actions occur in the manifest, plus 8 numbers from the ZIP directory. Computed by plain byte matching, so Python (training)
  and Kotlin (phone) agree exactly; a golden test (`MlTest.kt`) enforces it.
* **Model**: MLP `inputs -> 512 -> 256 -> 1`, numpy only (no pickle). File format `PMLM` (`pmlm.py`): numbers and strings only.
* **Data** (`collect.py`): open-source apps from F-Droid (benign), Android samples from MalwareBazaar (needs the `ABUSECH_AUTH_KEY`
  secret). Only features are kept (branch `ml-data`); samples are never executed. If the MalwareBazaar download endpoint differs
  from the one in `mb_download`, set the repository variable `MB_DOWNLOAD_URL` (use `{sha}` as placeholder).
* **Quality gate** (`train.py`): >=500 benign and >=300 malware samples, held-out test AUC >= 0.97, detection >= 80 %, false positives
  <= 1 %. If it fails nothing is published and phones keep the old model.
* **Publishing**: signed with the database keys (ECDSA + ML-DSA) to the `ml-model` branch; phones check version, signatures and sizes.
* **Phone behaviour**: *shadow* mode by default (score only goes to the event log). *Active* adds to the risk score; it never deletes or blocks.
  Applied to downloaded APKs and non-Play installs only, because the benign training data has no Google/ad SDKs.

Self-test (no network): `python3 ml/test_ml.py`. After editing `vocab.py` regenerate the golden files:
`python3 ml/test_ml.py --golden app/src/test/resources` (and expect the model to retrain from zero samples for the new vocabulary).
