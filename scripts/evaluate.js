'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '..');
const datasetPath = path.join(root, 'data', 'evaluation-cases.json');
const dataset = JSON.parse(fs.readFileSync(datasetPath, 'utf8'));
const source = fs.readFileSync(path.join(root, 'app.js'), 'utf8');
const values = new Map();
const localStorage = {
  getItem(key) { return values.has(key) ? values.get(key) : null; },
  setItem(key, value) { values.set(key, String(value)); },
  removeItem(key) { values.delete(key); },
  clear() { values.clear(); }
};
const window = {};
vm.runInNewContext(source, { window, localStorage, Date, Math, setInterval, clearInterval }, { filename: 'app.js' });
const FTI = window.FTI;

function metric(numerator, denominator) {
  return denominator ? numerator / denominator : null;
}
function summarize(rows) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  const falsePositives = [], falseNegatives = [];
  for (const row of rows) {
    const actual = row.label === 'fraud';
    const predicted = row.result.risk_score >= FTI.SCORING_CONFIG.thresholds.warning;
    if (actual && predicted) tp++;
    else if (!actual && predicted) { fp++; falsePositives.push(row.id); }
    else if (!actual && !predicted) tn++;
    else { fn++; falseNegatives.push(row.id); }
  }
  const precision = metric(tp, tp + fp);
  const recall = metric(tp, tp + fn);
  const specificity = metric(tn, tn + fp);
  const f1 = precision === null || recall === null || precision + recall === 0 ? null : 2 * precision * recall / (precision + recall);
  const accuracy = metric(tp + tn, tp + fp + tn + fn);
  const falsePositiveRate = specificity === null ? null : 1 - specificity;
  return {
    samples: rows.length, tp, fp, tn, fn,
    precision, recall, f1, accuracy, false_positive_rate: falsePositiveRate,
    false_positive_ids: falsePositives, false_negative_ids: falseNegatives
  };
}
function pct(value) { return value === null ? 'n/a' : (value * 100).toFixed(1) + '%'; }

if (!Array.isArray(dataset.cases) || dataset.cases.length === 0) throw new Error('Dataset has no cases.');
const seen = new Set();
for (const item of dataset.cases) {
  if (!item.id || seen.has(item.id)) throw new Error('Missing or duplicate case id: ' + item.id);
  seen.add(item.id);
  if (!['english', 'amharic', 'oromo', 'tigrinya'].includes(item.target_language)) throw new Error('Unsupported target_language: ' + item.target_language);
  if (!['fraud', 'benign'].includes(item.label)) throw new Error('Invalid label for ' + item.id);
  if (typeof item.text !== 'string' || !item.text.trim()) throw new Error('Empty text for ' + item.id);
  if (item.source !== 'synthetic') throw new Error('Only synthetic cases are permitted in this baseline dataset.');
}
const evaluated = dataset.cases.map(item => ({
  ...item,
  result: FTI.scoreRisk({ type: 'sms', text: item.text })
}));
const overall = summarize(evaluated);
const byLanguage = {};
for (const language of ['english', 'amharic', 'oromo', 'tigrinya']) {
  const rows = evaluated.filter(row => row.target_language === language);
  byLanguage[language] = {
    ...summarize(rows),
    detected_language_matches: rows.filter(row => row.result.nlp.language === language).length,
    detected_language_mismatches: rows.filter(row => row.result.nlp.language !== language).map(row => ({ id: row.id, detected: row.result.nlp.language }))
  };
}
const output = {
  dataset: {
    name: dataset.dataset_name,
    version: dataset.dataset_version,
    cases: dataset.cases.length,
    provenance: dataset.provenance,
    labels: { fraud: dataset.cases.filter(x => x.label === 'fraud').length, benign: dataset.cases.filter(x => x.label === 'benign').length }
  },
  model: 'FraudX rule-based heuristic engine',
  threshold: FTI.SCORING_CONFIG.thresholds.warning,
  score_interpretation: 'A heuristic score threshold, not a calibrated fraud probability.',
  overall,
  by_language: byLanguage
};
console.log(JSON.stringify(output, null, 2));
console.log('\nHuman-readable summary');
console.log('Overall: precision ' + pct(overall.precision) + ', recall ' + pct(overall.recall) + ', F1 ' + pct(overall.f1) + ', accuracy ' + pct(overall.accuracy) + ', FPR ' + pct(overall.false_positive_rate));
for (const [language, metrics] of Object.entries(byLanguage)) {
  console.log(language + ': n=' + metrics.samples + ', precision ' + pct(metrics.precision) + ', recall ' + pct(metrics.recall) + ', F1 ' + pct(metrics.f1) + ', accuracy ' + pct(metrics.accuracy) + ', FPR ' + pct(metrics.false_positive_rate) + ', language ID ' + metrics.detected_language_matches + '/' + metrics.samples);
}
console.log('\nWARNING: These are measurements on a small synthetic set, not production accuracy or real-world performance.');
