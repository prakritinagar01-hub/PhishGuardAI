# PhishGuard AI — Model Evaluation

## Model Information
- Version: 0.2.0
- Algorithm: Character TF-IDF + Logistic Regression
- Dataset: PhiUSIIL phishing URL dataset
- Input: URL string and 20 extracted URL features
- Split strategy: GroupShuffleSplit by hostname

## Dataset
- Total valid records: 235,362
- Legitimate: 134,850
- Phishing: 100,512
- Training records: 186,584
- Testing records: 48,778
- Shared hostnames between splits: 0

## Evaluation Results
- Accuracy: 99.65%
- Precision: 99.97%
- Recall: 99.25%
- F1 Score: 99.61%

## Confusion Matrix
| Actual / Predicted | Legitimate | Phishing |
|---|---:|---:|
| Legitimate | 26,974 | 6 |
| Phishing | 163 | 21,635 |

## Error Analysis
- False positives: 6
- False negatives: 163
- False-positive audit: ml/evaluation/false_positives.csv
- False-negative audit: ml/evaluation/false_negatives.csv

## Limitations
- Dataset labels may contain noise.
- Hostname grouping does not guarantee independence between related domains.
- Evaluation uses a single grouped holdout split.
- Dataset-labelled URLs are not independently verified as safe or malicious.
- Real-world performance has not been independently validated.

## Model Status
Experimental — not independently validated for production security decisions.
