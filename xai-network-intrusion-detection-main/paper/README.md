# Research paper status

**Status: not ready for submission.** This repository contains offline model experiments, a live capture prototype, and a separate live classifier. The packaged offline weights use synthetic data; the live classifier was trained from user-supplied CICIDS-derived flows and failed capture-held-out evaluation. Do not claim the draft metrics below as measured results.

The latest project validation is summarized in [`docs/OBJECTIVE_STATUS.md`](../docs/OBJECTIVE_STATUS.md) and the machine-readable reports in `reports/`. The capture-held-out report records macro-F1 0.226 and a known-attack alert rate of 1.81%; the project research gate failed. Earlier paper text and metrics were not produced by a reproducible independent evaluation and must be discarded or replaced.

A publishable study still requires a documented, reproducible dataset protocol; independent capture/site/time splits; calibrated evaluation; and clear separation of offline demonstration models from the live system. Do not describe this prototype as production-grade.
