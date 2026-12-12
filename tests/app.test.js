// Phase 2 regression suite: detection evidence, scoring provenance, and UI script checks.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'app.js'), 'utf8');

function makeEngine() {
  const values = new Map();
  const localStorage = {
    getItem(key) { return values.has(key) ? values.get(key) : null; },
    setItem(key, value) { values.set(key, String(value)); },
    removeItem(key) { values.delete(key); },
    clear() { values.clear(); }
  };
  const window = {};
  vm.runInNewContext(source, { window, localStorage, Date, Math, setInterval, clearInterval }, { filename: 'app.js' });
  return window.FTI;
}

test('app.js parses and exports the engine', () => {
  const FTI = makeEngine();
  assert.equal(typeof FTI.scoreRisk, 'function');
  assert.equal(typeof FTI.runShadowTest, 'function');
});

test('a warning in one sentence does not cancel a later credential request', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'Do not share your PIN with anyone. Send us your PIN now to unlock' });
  assert.equal(result.nlp.credentialRequest, true);
  assert.ok(result.risk_score >= 35);
});

test('Amharic PIN requests are detected', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'ፒን ኮድዎን አሁን ይላኩ' });
  assert.equal(result.nlp.language, 'amharic');
  assert.equal(result.nlp.credentialRequest, true);
  assert.ok(result.risk_score > 0);
});

test('Afaan Oromo PIN requests are detected', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'Pinsirma kee naaf ergi' });
  assert.equal(result.nlp.language, 'oromo');
  assert.equal(result.nlp.credentialRequest, true);
  assert.ok(result.risk_score > 0);
});

test('Tigrinya PIN requests are detected', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'ፒንካ ሕጂ ስደደለይ' });
  assert.equal(result.nlp.language, 'tigrinya');
  assert.equal(result.nlp.credentialRequest, true);
  assert.ok(result.risk_score > 0);
});

test('PIN matching uses token boundaries, not substrings', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'I am shopping now, send me the list immediately' });
  assert.equal(result.nlp.credentialRequest, false);
  assert.equal(result.nlp.triggers.some(item => item.term === 'pin'), false);
  assert.ok(result.risk_score < 35);
});

test('an urgent request for money is not classified SAFE', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'Mom my phone broke, send money to this number immediately' });
  assert.ok(result.risk_score >= 35);
  assert.notEqual(result.verdict, 'SAFE');
});

test('English with a colon is still identified as English', () => {
  const FTI = makeEngine();
  assert.equal(FTI.detectLanguage('Urgent: your account is locked').lang, 'english');
});

test('a request for the recently texted code is detected', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'Please send the code we just texted you' });
  assert.equal(result.nlp.credentialRequest, true);
  assert.ok(result.risk_score >= 35);
});

test('asking for a password and telebirr PIN is detected', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'Hello this is Ethio telecom verification. We need your account password and telebirr PIN for security check. This is urgent.' });
  assert.equal(result.nlp.credentialRequest, true);
  assert.ok(result.risk_score >= 35);
});

test('an account lockout message with a suspicious link is flagged', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'Your account is locked, click http://bit.ly/x to verify' });
  assert.equal(result.nlp.contextLabel, 'impersonation');
  assert.ok(result.risk_score >= 35);
});

test('a legitimate OTP alert with a warning is not treated as a credential request', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'Your telebirr OTP is 847392. Do not share it with anyone.' });
  assert.equal(result.nlp.credentialRequest, false);
  assert.equal(result.verdict, 'SAFE');
});

test('ordinary winner language is not flagged by a substring match', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'I know you won the game, winner!' });
  assert.equal(result.verdict, 'SAFE');
});

test('a normal shopping list request is safe', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'Please send me your shopping list' });
  assert.equal(result.verdict, 'SAFE');
});

test('a normal meeting message is safe', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'Meeting at 3pm tomorrow' });
  assert.equal(result.verdict, 'SAFE');
});

test('Ethiopian 09 and +2519 phone formats normalize to the same number', () => {
  const FTI = makeEngine();
  assert.equal(FTI.normalizePhoneNumber('0912345678'), '+251912345678');
  assert.equal(FTI.normalizePhoneNumber('+251912345678'), '+251912345678');
});

test('reports from equivalent local and international formats are grouped', () => {
  const FTI = makeEngine();
  FTI.submitReport({ number: '0912345678', messageText: 'First report' });
  const report = FTI.submitReport({ number: '+251912345678', messageText: 'Second report' });
  assert.equal(report.reportCount, 2);
  assert.equal(FTI.Store.get(FTI.KEYS.userReports).length, 1);
});

test('Rules Lab conditions affect matching results', () => {
  const FTI = makeEngine();
  FTI.Store.set(FTI.KEYS.traffic, [
    { id: 'a', sender: '0912345678', type: 'sms', text: 'Please send your PIN', velocity: 2 },
    { id: 'b', sender: '0912345679', type: 'sms', text: 'Meeting at 3pm', velocity: 2 }
  ]);
  const pinRule = FTI.runShadowTest({ condition: 'keyword_match("pin")', threshold: 0, action: 'WARN', enabled: true });
  const otpRule = FTI.runShadowTest({ condition: 'keyword_match("otp")', threshold: 0, action: 'WARN', enabled: true });
  assert.equal(pinRule.matched, 1);
  assert.equal(otpRule.matched, 0);
  assert.equal(pinRule.groundTruthAvailable, false);
  assert.equal(Object.hasOwn(pinRule, 'falsePositiveRate'), false);
});

test('unsupported Rules Lab expressions are rejected rather than silently ignored', () => {
  const FTI = makeEngine();
  FTI.Store.set(FTI.KEYS.traffic, [{ id: 'a', sender: '0912345678', type: 'sms', text: 'hello' }]);
  const result = FTI.runShadowTest({ condition: 'eval(alert(1))', threshold: 0, action: 'WARN', enabled: true });
  assert.match(result.error, /Unsupported condition/);
});

test('case summaries do not print null events per hour', () => {
  const FTI = makeEngine();
  const c = FTI.generateCase({
    id: 'case-test', sender: '0912345678', type: 'sms',
    text: 'We need your account password and telebirr PIN. This is urgent.',
    duration: null
  });
  assert.ok(c);
  assert.doesNotMatch(c.summary, /null per hour/);
});

test('the two UI pages use the actual action property and do not auto-sync', () => {
  const simulation = fs.readFileSync(path.join(root, 'simulation.html'), 'utf8');
  const stream = fs.readFileSync(path.join(root, 'cdr-stream.html'), 'utf8');
  assert.doesNotMatch(simulation, /result\.recommendedAction/);
  assert.doesNotMatch(stream, /risk\.recommendedAction/);
  assert.doesNotMatch(simulation, /syncToConsortium\s*\(/);
  assert.doesNotMatch(stream, /syncToConsortium\s*\(/);
});

test('dashboard refresh recalculates saved scores using the engine', () => {
  const FTI = makeEngine();
  const tx = { id: 'score-test', sender: '0912345678', type: 'sms', text: 'Send me your PIN now', duration: null, velocity: null };
  FTI.Store.set(FTI.KEYS.traffic, [tx]);
  FTI.refreshTrafficScores();
  const saved = FTI.Store.get(FTI.KEYS.traffic)[0];
  const expected = FTI.scoreRisk(tx);
  assert.equal(saved.riskScore, expected.risk_score);
  assert.equal(saved.verdictClass, expected.verdictClass);
});

test('watchlist lookup normalizes 09 and +2519 number formats', () => {
  const FTI = makeEngine();
  FTI.Store.set(FTI.KEYS.consortiumList, [{ number: '+251912345678', entityType: 'flagged_fraud_signal' }]);
  assert.ok(FTI.checkConsortium('0912345678'));
});

test('all inline page scripts are syntactically valid JavaScript', () => {
  const pages = ['index.html', 'simulation.html', 'dashboard.html', 'cdr-stream.html', 'consortium.html', 'investigations.html', 'report.html', 'rules-lab.html'];
  for (const page of pages) {
    const html = fs.readFileSync(path.join(root, page), 'utf8');
    const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)];
    for (const script of scripts) {
      assert.doesNotThrow(() => new Function(script[1]), page + ' inline script should parse');
    }
  }
});

test('report page does not claim unverified reports boost risk scores', () => {
  const html = fs.readFileSync(path.join(root, 'report.html'), 'utf8');
  assert.doesNotMatch(html, /\+25% risk boost/i);
  assert.match(html, /do not increase risk scores/i);
});

test('a standalone winner/game word does not activate the reward-phishing context', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'I know you won the game, winner!' });
  assert.equal(result.nlp.contextLabel, 'benign');
  assert.equal(result.risk_score, 0);
  assert.equal(result.verdict, 'SAFE');
});

test('a concrete prize and claim lure still activates reward-phishing context', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'Congratulations! You won 50000 Birr telebirr reward. Claim now' });
  assert.equal(result.nlp.contextLabel, 'phishing');
  assert.ok(result.risk_score >= 35);
});


test('negation applies to the request verb, not unrelated later text', () => {
  const FTI = makeEngine();
  const activeThenCaution = FTI.scoreRisk({ text: "Send your PIN now. Don't share it publicly." });
  const negatedRequest = FTI.scoreRisk({ text: "Don't send your PIN to anyone." });
  assert.equal(activeThenCaution.nlp.credentialRequest, true);
  assert.equal(negatedRequest.nlp.credentialRequest, false);
});

test('detection results expose exact evidence and score provenance', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'Please send your account password now.' });
  assert.ok(result.nlp.evidenceSentences.some(sentence => sentence.includes('send your account password')));
  assert.equal(result.score_breakdown.configVersion, '2.0.0');
  assert.ok(result.explanation.scoreMeaning.includes('not a probability'));
  assert.ok(result.score_breakdown.components.length > 0);
});

test('central scoring configuration exposes thresholds and provisional weights', () => {
  const FTI = makeEngine();
  assert.equal(FTI.SCORING_CONFIG.thresholds.warning, 35);
  assert.equal(FTI.SCORING_CONFIG.thresholds.blockRecommended, 70);
  assert.equal(FTI.SCORING_CONFIG.contributions.credentialRequest, 35);
});


test('synthetic evaluation dataset has unique, valid, privacy-safe examples', () => {
  const dataset = JSON.parse(fs.readFileSync(path.join(root, 'data', 'evaluation-cases.json'), 'utf8'));
  assert.equal(dataset.cases.length, 28);
  const ids = new Set();
  for (const item of dataset.cases) {
    assert.ok(item.id && !ids.has(item.id));
    ids.add(item.id);
    assert.ok(['english', 'amharic', 'oromo', 'tigrinya'].includes(item.target_language));
    assert.ok(['fraud', 'benign'].includes(item.label));
    assert.equal(item.source, 'synthetic');
    assert.ok(typeof item.text === 'string' && item.text.length > 0);
    assert.doesNotMatch(item.text, /\\+251\\d{9}|09\\d{8}/);
  }
});

test('evaluation script parses and package exposes the evaluate command', () => {
  const evaluator = fs.readFileSync(path.join(root, 'scripts', 'evaluate.js'), 'utf8');
  assert.doesNotThrow(() => new Function(evaluator));
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts.evaluate, 'node scripts/evaluate.js');
});


test('Amharic PIN suffix variant is detected and not mislabelled Tigrinya', () => {
  const FTI = makeEngine();
  const result = FTI.scoreRisk({ text: 'ፒንካን ይላኩ' });
  assert.equal(result.nlp.language, 'amharic');
  assert.equal(result.nlp.credentialRequest, true);
  assert.ok(result.risk_score >= 35);
});

test('Tigrinya-specific markers take precedence over generic Ge\'ez script detection', () => {
  const FTI = makeEngine();
  assert.equal(FTI.detectLanguage('ፒን ሕጂ ስደድ').lang, 'tigrinya');
  assert.equal(FTI.detectLanguage('ጽባሕ ክንራኸብ ኢና').lang, 'tigrinya');
});

test('common Afaan Oromo greeting markers are recognized provisionally', () => {
  const FTI = makeEngine();
  assert.equal(FTI.detectLanguage('Akkam jirta?').lang, 'oromo');
  assert.equal(FTI.detectLanguage('Boru wal argina.').lang, 'oromo');
});
