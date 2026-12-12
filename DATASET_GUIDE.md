# FraudX dataset and evaluation guide

## Current baseline dataset

File: `data/evaluation-cases.json`  
Version: `0.1.0`  
Size: 28 synthetic examples  
Labels: 14 `fraud`, 14 `benign`  
Languages represented: English, Amharic, Afaan Oromo and Tigrinya.

Every current row is synthetic and authored for engineering checks. No subscriber messages, names, phone numbers, credentials, call records or other personal data are included.

**This is a development baseline, not an independent test set.** Examples have been inspected during development, and at least one miss found in this set was used to improve a rule. Therefore, the reported metrics must not be presented as an unbiased estimate of generalization or production performance.

## Run the evaluation

```bash
npm test
npm run evaluate
```

The evaluator:
- uses the current warning threshold in `FTI.SCORING_CONFIG`;
- predicts fraud when the heuristic score is at least that threshold;
- reports TP, FP, TN, FN, precision, recall, F1, accuracy and false-positive rate;
- reports metrics separately by the dataset's intended language label;
- reports language-identification mismatches;
- lists false-positive and false-negative case IDs.

The score is not a probability. The output metrics apply only to this exact synthetic dataset and current rule configuration.

## What is required before a credible benchmark

1. Define a written label policy. Distinguish credential theft, phishing, impersonation, urgent-payment pressure, benign OTP notifications, legitimate account alerts, ordinary requests and ambiguous cases.
2. Have at least two independent fluent annotators label each non-English example. Resolve disagreements with a third reviewer. Record the language, dialect/variety, script, code-switching and uncertainty.
3. Keep a development set separate from a locked test set. Do not tune rules on the locked test examples. Split by campaign/template/source where possible, not just randomly by message, to reduce near-duplicate leakage.
4. Include realistic benign hard negatives: legitimate OTP alerts, bank notices, payment receipts, school messages, family requests and customer-service conversations.
5. Include realistic fraud variations without relying only on exact keywords. Include spelling variation, transliteration, code-switching and different ways of expressing the same intent.
6. Report sample counts and confidence intervals with metrics. Small language groups should be marked as insufficient evidence, not summarized as high accuracy.
7. Re-evaluate after every rule or model change using a locked test set.

## Data protection and safety

- Prefer synthetic data while the project is in prototype stage.
- Do not upload personal SMS, call recordings, contact lists, phone numbers, OTPs, PINs, passwords, account IDs or subscriber metadata to this repository.
- If real-world research data is ever considered, obtain appropriate permission and informed consent, remove direct and indirect identifiers, restrict access, define retention/deletion rules, and seek guidance from the relevant school, research supervisor and ethics process before collecting it.
- Do not use real people's private messages as a public dataset without permission.
- Never use the evaluation results to block a real subscriber or make a high-impact decision.

## Current known limitations

- The current set is small and synthetic, so it cannot represent the diversity of real telecom fraud or legitimate communications in Ethiopia.
- Phrase labels and language attribution need native-speaker review.
- Language identification can be wrong for short, mixed-language or transliterated text.
- A zero false-positive count on this dataset does not mean the real-world false-positive rate is zero.
