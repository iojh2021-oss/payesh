# Benign features exported from phones

Put the file `payesh-ml-benign.jsonl` (written to Download by the "save to Download" button of the app, next to the event log)
into this folder, e.g. as `my-phone.jsonl`, and commit it. The next "Train ML model" run adds those rows as **benign** samples.

Why: the F-Droid apps used as the benign set have no Google/ad SDKs, so the model otherwise flags popular commercial apps.

What is in a row: the feature bits and 8 numbers only. No package name, no APK hash (the id is a salted hash that only that phone can
reproduce), no file. Only apps you marked as trusted or that were installed from Google Play are exported.
Rows with label 1, a different vocabulary or a malformed shape are ignored. Run `python3 ml/test_ml.py` after changing anything here.
