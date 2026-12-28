# Task 02: Analyze supplied network logs (simulated practice audit)

## Run
Python 3, standard library only: `python run_tests.py`

## Workflow
`input/practice-data.csv` (unchanged) + `baseline/asset_register.csv` (Task 1 output)
-> `analyze_logs.py` -> `output/log_analysis.csv`, `output/asset_summary.csv`
`run_tests.py` also writes `output/validation-results.csv` and `evidence/*.log`.

## Triage rules (my assumptions, applied in this order)
1. High severity: priority_investigation.
2. access_denied with decision allow: investigate (the two fields conflict).
3. Low severity and decision allow: likely_false_positive.
4. Everything else: investigate.

## Results (24 alerts)
| Asset | Total | Likely false positive | Investigate | Priority |
|---|---|---|---|---|
| LAB-01 | 8 | 0 | 5 | 3 |
| LAB-02 | 10 | 2 | 4 | 4 |
| LAB-03 | 6 | 0 | 3 | 3 |

Likely false positives: EVENT-0010 and EVENT-0015.
EVENT-0001 and EVENT-0024 show access_denied but were allowed, so they are not dismissed.

## Validation rules
All fields required; asset must exist in the baseline; severity is low/medium/high and decision is allow/deny/review
(taken from values seen in the data); event_id must be unique. Rejected rows are reported, not corrected.

## Limitations
- The data has no confirmed true/false label, so "likely false positive" is a rule-based judgement and accuracy cannot be measured.
- No timestamps, IP addresses or ports, so frequency, sequence and source cannot be analysed.
- The dictionary does not define severity or decision meanings.
- Files in `tests/` each add one synthetic row (EVENT-9002, EVENT-9003) for testing only.
