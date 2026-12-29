# PhishGuard AI — Model Card

## 1. Model Overview

- Model name: PhishGuard AI URL Classifier
- Model type: Random Forest Classifier
- Framework: Scikit-learn
- Task: URL-based phishing classification
- Input: URL-derived numerical features
- Output: Binary prediction (0 or 1)
- Model status: Experimental baseline
- Model version: 0.1.0

### Intended use

This model is an experimental research prototype for identifying potentially suspicious URLs using URL-based structural features.

### Limitations

- The training dataset is small.
- Phishing samples come from OpenPhish.
- Non-phishing samples are unverified Tranco reference candidates.
- Dataset source bias may inflate evaluation results.
- Predictions must not be treated as definitive proof that a URL is safe or malicious.

## 2. Dataset Information

| Property | Value |
|---|---|
| Total records | 470 |
| OpenPhish records | 235 |
| Tranco reference candidates | 235 |
| Unique registered domains | 326 |
| Duplicate domain records | 144 |

### Label definitions

- Label 1: URL present in the OpenPhish feed.
- Label 0: URL selected from the Tranco reference list.
- Label 0 does not guarantee that a website is safe.

## 3. Evaluation

- Split strategy: GroupShuffleSplit
- Grouping: Registered domain
- Training samples: 391
- Testing samples: 79
- Test accuracy: 1.00
- Test precision: 1.00
- Test recall: 1.00
- Test F1-score: 1.00

### Evaluation warning

These metrics are preliminary and potentially inflated by dataset source bias. All positive samples originate from OpenPhish, while all negative samples originate from Tranco.

The evaluation does not establish real-world phishing detection performance. Independent, diverse and manually verified datasets are required before making reliability claims.

## 4. Input Features

The classifier uses 20 numerical URL features:

- URL length and entropy
- Domain length
- Subdomain count
- Path length
- Dot and hyphen counts
- At-symbol detection
- Encoded character count
- Punycode detection
- Suspicious TLD indicator
- Query parameter counts
- Digit count
- IP address detection
- HTTPS indicator
- URL shortener detection
- Brand lookalike signals
- Suspicious word count

## 5. Security and Privacy

- The current feature extraction process does not open or visit submitted URLs.
- No webpage content is downloaded.
- Predictions are based on URL structure only.
- HTTPS does not guarantee that a website is trustworthy.
- A low phishing score does not guarantee safety.

## 6. Future Improvements

- Add independently verified phishing and benign datasets.
- Improve dataset diversity and reduce source bias.
- Evaluate on temporally separated data.
- Improve brand impersonation detection.
- Add explainable prediction reasons.
- Monitor false positives and false negatives.
- Calibrate prediction probabilities before displaying risk percentages.

## 7. Responsible Use

PhishGuard AI is a security-assistance prototype, not a replacement for browser security, antivirus software or human investigation.