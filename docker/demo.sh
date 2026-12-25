#!/bin/sh
# Runs inside the container: analyses the sample alerts once, then opens the dashboard.
set -e
SAMPLES=data/samples
if [ ! -f data/out/evaluation.json ]; then
    python -m blueteam baseline $SAMPLES/synthetic_baseline.jsonl
    python -m blueteam replay $SAMPLES/synthetic_attacks.jsonl
    python -m blueteam report --truth $SAMPLES/synthetic_attacks_truth.csv --send
    python -m blueteam evaluate $SAMPLES/synthetic_attacks.jsonl $SAMPLES/synthetic_attacks_truth.csv
fi
exec python -m streamlit run dashboard.py
