/* ======================================================================
   Real-Time AI Telecom Fraud Interceptor — Core Engine
   Ethio telecom / telebirr Protection Platform
   ====================================================================== */

(function (global) {
  'use strict';

  // ── STORAGE KEYS ─────────────────────────────────────────────────────
  const KEYS = {
    traffic: 'fti_traffic',
    blacklist: 'fti_blacklist',
    userReports: 'fti_reports',
    investigations: 'fti_cases',
    rules: 'fti_rules',
    consortiumList: 'fti_consortium'
  };

  // Centralized provisional weights. These are not calibrated probabilities.
  const SCORING_CONFIG = Object.freeze({
    version: '2.0.0',
    maxScore: 100,
    thresholds: Object.freeze({ warning: 35, blockRecommended: 70 }),
    contributions: Object.freeze({
      contextualKeywordsMax: 30, contextualKeywordsMultiplier: 0.22,
      verifiedVoip: 12, velocityHigh: 12, velocityModerate: 6,
      urgencyPerMarker: 4, urgencyMax: 10, phishingContext: 20,
      impersonationContext: 25, credentialRequest: 35,
      credentialRequestWithUrgency: 5, urgentMoneyRequest: 25,
      shortCallCredentialRequest: 8, localWatchlistMatch: 25,
      localDemoListMatch: 15
    }),
    velocity: Object.freeze({ moderateAbove: 20, highAbove: 50 })
  });

  // ── MULTILINGUAL NLP DICTIONARIES ─────────────────────────────────────
  const NLP_KEYWORDS = {
    // Amharic fraud terms
    amharic: {
      'ቴሌብር': { weight: 85, cat: 'credential', lang: 'am' },
      'ቅናት': { weight: 40, cat: 'reward', lang: 'am' },
      'ድልዎ': { weight: 70, cat: 'reward', lang: 'am' },
      'አስቸኳይ': { weight: 55, cat: 'urgent', lang: 'am' },
      'ፒን ኮድ': { weight: 95, cat: 'credential', lang: 'am' },
      'ኦቲፒ': { weight: 90, cat: 'credential', lang: 'am' },
      'ፓስወርድ': { weight: 85, cat: 'credential', lang: 'am' },
      'ገንቢ': { weight: 70, cat: 'reward', lang: 'am' },
      'ክፍያ': { weight: 30, cat: 'payment', lang: 'am' },
      'አካውንት': { weight: 45, cat: 'credential', lang: 'am' },
      'ባንክ': { weight: 50, cat: 'credential', lang: 'am' },
      'ማረጋገጥ': { weight: 60, cat: 'verification', lang: 'am' },
      'ማጭበርበር': { weight: 80, cat: 'threat', lang: 'am' },
      'አስቸኳይ ገንዘብ': { weight: 78, cat: 'urgent', lang: 'am' },
      'ደንበኛ አገልግሎት': { weight: 35, cat: 'impersonation', lang: 'am' },
      'ሲም ካርድ': { weight: 65, cat: 'credential', lang: 'am' }
    },
    // Afaan Oromo fraud terms
    oromo: {
      'telebirr': { weight: 85, cat: 'credential', lang: 'or' },
      'pinsirma': { weight: 95, cat: 'credential', lang: 'or' },
      'lakkoftuu': { weight: 50, cat: 'credential', lang: 'or' },
      'talaaltii': { weight: 70, cat: 'reward', lang: 'or' },
      'safuu': { weight: 30, cat: 'threat', lang: 'or' },
      'dhibbantaa': { weight: 55, cat: 'urgent', lang: 'or' },
      'maallaqasaa': { weight: 78, cat: 'urgent', lang: 'or' },
      'walii galtee': { weight: 45, cat: 'verification', lang: 'or' },
      'jecha darbee': { weight: 85, cat: 'credential', lang: 'or' },
      'kaffaltiidha': { weight: 30, cat: 'payment', lang: 'or' }
    },
    // Tigrinya fraud terms
    tigrinya: {
      'ተሌብር': { weight: 85, cat: 'credential', lang: 'ti' },
      'ፒን': { weight: 95, cat: 'credential', lang: 'ti' },
      'ኦቲፒ': { weight: 90, cat: 'credential', lang: 'ti' },
      'ስራሕ': { weight: 35, cat: 'payment', lang: 'ti' },
      'ዓወንታ': { weight: 70, cat: 'reward', lang: 'ti' },
      'ብኸበር': { weight: 55, cat: 'urgent', lang: 'ti' },
      'ገንዘብ': { weight: 50, cat: 'payment', lang: 'ti' },
      'ምርጓጋ': { weight: 80, cat: 'threat', lang: 'ti' },
      'ኣካውንት': { weight: 45, cat: 'credential', lang: 'ti' },
      'ካርዲ ሲም': { weight: 65, cat: 'credential', lang: 'ti' }
    },
    // English fraud terms
    english: {
      'telebirr': { weight: 85, cat: 'credential', lang: 'en' },
      'pin': { weight: 95, cat: 'credential', lang: 'en' },
      'otp': { weight: 92, cat: 'credential', lang: 'en' },
      'password': { weight: 85, cat: 'credential', lang: 'en' },
      'reward': { weight: 60, cat: 'reward', lang: 'en' },
      'urgent': { weight: 55, cat: 'urgent', lang: 'en' },
      'verification': { weight: 50, cat: 'verification', lang: 'en' },
      'account': { weight: 45, cat: 'credential', lang: 'en' },
      'bank': { weight: 50, cat: 'credential', lang: 'en' },
      'sim card': { weight: 65, cat: 'credential', lang: 'en' },
      'cash request': { weight: 70, cat: 'urgent', lang: 'en' },
      'congratulations': { weight: 50, cat: 'reward', lang: 'en' },
      'winner': { weight: 65, cat: 'reward', lang: 'en' },
      'verify your': { weight: 60, cat: 'verification', lang: 'en' },
      'click here': { weight: 55, cat: 'phishing', lang: 'en' },
      'free data': { weight: 50, cat: 'reward', lang: 'en' },
      'expire': { weight: 40, cat: 'urgent', lang: 'en' },
      'suspended': { weight: 50, cat: 'urgent', lang: 'en' },
      'fraud': { weight: 75, cat: 'threat', lang: 'en' },
      'scam': { weight: 75, cat: 'threat', lang: 'en' },
      'social security': { weight: 80, cat: 'credential', lang: 'en' },
      'credit card': { weight: 70, cat: 'credential', lang: 'en' },
      'send money': { weight: 72, cat: 'urgent', lang: 'en' },
      'confirm identity': { weight: 68, cat: 'verification', lang: 'en' },
      'immediately': { weight: 48, cat: 'urgent', lang: 'en' }
    }
  };

  // Urgent tone indicators across languages
  const URGENCY_MARKERS = ['urgent', 'immediately', 'now', 'expire', 'suspended', 'አስቸኳይ', 'dhibbantaa', 'ብኸበር', 'expire', 'warning', 'deadline', 'limited time', 'act now'];

  // Credential request patterns
  const CREDENTIAL_PATTERNS = ['pin', 'otp', 'password', 'code', 'ፒን', 'ኦቲፒ', 'pinsirma', 'ፓስወርድ', 'verification code', 'security code', 'ስሪት ቁጥር', 'jecha darbee'];

  // VoIP / suspicious number patterns
  const VOIP_PATTERNS = [
    /^011\d{7}$/, // Landline-style
    /^\+?1\d{10}$/, // International format
    /^0{5,}/, // Suspiciously repeated
    /^(\d)\1{6,}$/, // Repeated single digit
    /^\+\d{12,}$/ // Very long international
  ];

  // ── DATA STORES ──────────────────────────────────────────────────────
  const Store = {
    get(key) { try { return JSON.parse(localStorage.getItem(key)) || []; } catch { return []; } },
    set(key, val) { localStorage.setItem(key, JSON.stringify(val)); },
    push(key, item) { const d = this.get(key); d.unshift(item); this.set(key, d.slice(0, 500)); return d; },
    remove(key, id) { const d = this.get(key).filter(x => x.id !== id); this.set(key, d); return d; }
  };

  // ── ID GENERATOR ─────────────────────────────────────────────────────
  function genId() { return 'TX-' + Date.now().toString(36).toUpperCase() + '-' + Math.random().toString(36).slice(2, 6).toUpperCase(); }

  // Escape untrusted text before placing it inside an HTML template.
  function escapeHTML(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, char => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    })[char]);
  }

  // ── TEXT AND PHONE NORMALIZATION ──────────────────────────────────────
  function normalizeText(text) {
    return String(text || '').normalize('NFKC').toLowerCase()
      .replace(/[\u200B-\u200D\uFEFF]/g, '')
      .replace(/[‐‑‒–—]/g, '-')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function containsTerm(text, term) {
    const source = normalizeText(text);
    const needle = normalizeText(term);
    if (!needle) return false;
    if (/^[a-z0-9 ]+$/i.test(needle)) {
      const pattern = needle.split(' ').map(word => word.replace(/[.*+?^$|()\[\]{}\\]/g, '\\$&')).join('\\s+');
      return new RegExp('(^|[^a-z0-9_])' + pattern + '(?=$|[^a-z0-9_])', 'i').test(source);
    }
    return source.includes(needle);
  }

  function normalizePhoneNumber(number) {
    const compact = String(number || '').trim().replace(/[\s().-]/g, '');
    if (!/^\+?\d{7,15}$/.test(compact)) return compact;
    if (/^09\d{8}$/.test(compact)) return '+251' + compact.slice(1);
    if (/^2519\d{8}$/.test(compact)) return '+' + compact;
    return compact;
  }

  function isValidPhoneNumber(number) {
    const compact = String(number || '').replace(/[\s().-]/g, '');
    return /^\+?\d{7,15}$/.test(compact);
  }

  function detectLanguage(text) {
    const sourceText = String(text || '');
    if (!sourceText.trim()) return { lang: 'unknown', confidence: 0, script: 'none' };
    const hasGeez = /[\u1200-\u137F]/.test(sourceText);
    const tigrinyaMarkers = ['ተሌብር', 'ስራሕ', 'ዓወንታ', 'ብኸበር', 'ምርጓጋ', 'ኣካውንት', 'ካርዲ ሲም', 'ሕጂ', 'ስደደለይ', 'ስደድ', 'ስደዱ', 'ጽባሕ', 'ክንራኸብ', 'ኣለኻ'];
    if (tigrinyaMarkers.some(term => sourceText.includes(term)) || /[ኣዓቐቑቒቓቔቕቖ]/.test(sourceText)) {
      return { lang: 'tigrinya', confidence: 0.82, script: 'geez-ti' };
    }
    if (hasGeez) return { lang: 'amharic', confidence: 0.82, script: 'geez-am' };
    const normalized = normalizeText(sourceText);
    const oromoMarkers = /\b(?:akkam|jirta|boru|argina|bula|beekti|gama|kana|kanatti|sirra|sirraa|ta'i|ergaa|ergan|haala|waluma|jechoota|pinsirma|talaaltii|safuu|dhibbantaa|maallaqasaa|walii galtee|jecha darbee|kaffaltiidha|naaf|ergi)\b/i;
    if (oromoMarkers.test(normalized)) return { lang: 'oromo', confidence: 0.82, script: 'latin-or' };
    if (/^[a-z\d\s.,!?'"():;\-_/]+$/i.test(sourceText)) return { lang: 'english', confidence: 0.95, script: 'latin-en' };
    return { lang: 'unknown', confidence: 0.3, script: 'mixed' };
  }

  function classifyNLP(text) {
    const sourceText = String(text || '');
    const normalized = normalizeText(sourceText);
    const langInfo = detectLanguage(sourceText);
    const triggers = [];
    Object.entries(NLP_KEYWORDS).forEach(([lang, dict]) => {
      Object.entries(dict).forEach(([term, info]) => {
        if (containsTerm(sourceText, term) && !triggers.some(t => t.term === term)) {
          triggers.push({ term, weight: info.weight, category: info.cat, language: info.lang, source: lang });
        }
      });
    });

    const sentences = sourceText.split(/[.!?\n;]+/).map(normalizeText).filter(Boolean);
    const secrets = ['pin', 'otp', 'password', 'verification code', 'security code', 'code', 'ፒን', 'ፒን ኮድ', 'ኦቲፒ', 'ፓስወርድ', 'pinsirma', 'jecha darbee'];
    const verbs = ['send', 'share', 'give', 'provide', 'enter', 'type', 'reply with', 'tell me', 'disclose', 'need', 'require', 'request'];
    // Negation attaches to the request verb, not any unrelated phrase in the sentence.
    const negatedRequest = /\b(?:do not|don't|never|must not|should not|shouldn't)\s+(?:ever\s+)?(?:send|share|give|provide|enter|type|reply|tell|disclose|need|require|request)\b/i;
    const englishRequestSentences = sentences.filter(sentence => {
      const hasSecret = secrets.some(term => containsTerm(sentence, term));
      const asks = verbs.some(verb => containsTerm(sentence, verb));
      return hasSecret && asks && !negatedRequest.test(sentence);
    });
    const englishRequest = englishRequestSentences.length > 0;

    // These phrase patterns are intentionally conservative and need native-speaker review.
    const amharicRequest = /ፒን(?:\s*ኮድ)?(?:ዎን|ካን?|ኮድዎን)?\s*(?:አሁን\s*)?(?:ይላኩ|ላኩ|ይስደዱ|ስደዱ)|(?:ኦቲፒ|ፓስወርድ)\s*(?:ኮድዎን\s*)?(?:ይላኩ|ላኩ)/.test(sourceText);
    const oromoRequest = /pinsirma(?:\s+\w+){0,3}\s+(?:naaf\s+)?(?:ergi|ergaa)|(?:ergi|ergaa)(?:\s+\w+){0,3}\s+pinsirma/i.test(normalized);
    const tigrinyaRequest = /ፒንካ?\s*ሕጂ\s*(?:ስደደለይ|ስደድ|ስደዱ)/.test(sourceText);
    const credentialRequest = englishRequest || amharicRequest || oromoRequest || tigrinyaRequest;

    const moneyRequest = /\b(?:send|transfer|give)\s+(?:me\s+)?money\b/i.test(normalized) ||
      /\bmaallaqa\b.{0,35}\b(?:ergi|ergaa|kenni)\b/i.test(normalized);
    const urgencyTerms = ['urgent', 'immediately', 'now', 'expire', 'suspended', 'warning', 'deadline', 'limited time', 'act now', 'አስቸኳይ', 'dhibbantaa', 'ብኸበር'];
    const urgencyMatches = urgencyTerms.filter(term => containsTerm(sourceText, term));

    let contextLabel = 'benign';
    let contextConfidence = 0.3;
    if (credentialRequest) {
      contextLabel = 'credential_theft';
      contextConfidence = 0.82;
    } else if (triggers.some(t => t.category === 'reward') &&
      /\b(?:claim|prize|cash|reward|free|congratulations|birr|airtime|data)\b/i.test(normalized)) {
      contextLabel = 'phishing';
      contextConfidence = 0.72;
    } else if (moneyRequest && urgencyMatches.length) {
      contextLabel = 'pressure_tactic';
      contextConfidence = 0.66;
    } else if ((triggers.some(t => t.category === 'verification') || /\b(?:account|bank|telebirr)\b/i.test(normalized)) &&
      (/\b(?:click|link|verify|confirm|suspended|locked)\b/i.test(normalized) || /https?:\/\//i.test(normalized))) {
      contextLabel = 'impersonation';
      contextConfidence = 0.68;
    } else if (triggers.some(t => t.category === 'urgent') && /\b(?:send|pay|claim|click|transfer|immediately)\b/i.test(normalized)) {
      contextLabel = 'pressure_tactic';
      contextConfidence = 0.58;
    }
    const evidenceSentences = [];
    if (englishRequestSentences.length) evidenceSentences.push(...englishRequestSentences);
    if (amharicRequest) evidenceSentences.push(...sourceText.split(/[.!?\n;]+/).map(s => s.trim()).filter(s => /ፒን|ኦቲፒ|ፓስወርድ/.test(s)));
    if (oromoRequest) evidenceSentences.push(...sourceText.split(/[.!?\n;]+/).map(s => s.trim()).filter(s => /pinsirma/i.test(s)));
    if (tigrinyaRequest) evidenceSentences.push(...sourceText.split(/[.!?\n;]+/).map(s => s.trim()).filter(s => /ፒን/.test(s)));
    const uniqueEvidence = [...new Set(evidenceSentences)].filter(Boolean);
    const reviewNotes = [];
    if (['amharic', 'oromo', 'tigrinya'].includes(langInfo.lang)) reviewNotes.push('Multilingual phrase rules are provisional and require native-speaker validation.');
    if (langInfo.lang === 'unknown' || langInfo.lang === 'english') reviewNotes.push('Language detection is heuristic; mixed-language or transliterated text may be misclassified.');
    if (!uniqueEvidence.length && contextLabel === 'benign') reviewNotes.push('No supported suspicious intent pattern was found; this does not prove the message is safe.');
    const heuristicConfidence = Math.min(0.9, 0.35 + triggers.length * 0.06 + (credentialRequest ? 0.18 : 0));
    return {
      language: langInfo.lang, languageConfidence: langInfo.confidence, script: langInfo.script,
      contextLabel, contextConfidence, heuristicConfidence, triggers, triggerCount: triggers.length,
      credentialRequest, credentialRequestEvidence: uniqueEvidence, evidenceSentences: uniqueEvidence,
      reviewNotes, moneyRequest, urgencyMatches
    };
  }

  function scoreRisk(data) {
    const input = data || {};
    const sender = String(input.sender || '').trim();
    const type = input.type === 'call' ? 'call' : 'sms';
    const text = String(input.text || '');
    const duration = input.duration === null || input.duration === undefined || input.duration === '' ? null : (Number.isFinite(Number(input.duration)) ? Number(input.duration) : null);
    const nlp = classifyNLP(text);
    let score = 0;
    const triggerReasons = [];
    const weights = SCORING_CONFIG.contributions;

    // Keywords contribute only when context supports a suspicious interpretation.
    const topKeywords = nlp.triggers.slice(0, 6);
    const keywordSum = topKeywords.reduce((sum, term) => sum + term.weight, 0);
    const keywordContribution = nlp.contextLabel === 'benign' ? 0 : Math.min(weights.contextualKeywordsMax, keywordSum * weights.contextualKeywordsMultiplier);
    score += keywordContribution;
    if (keywordContribution > 0) {
      triggerReasons.push({
        signal: 'CONTEXTUAL_KEYWORD_MATCH',
        weight: keywordContribution,
        detail: `${nlp.triggerCount} relevant term(s) found in a suspicious message context`,
        terms: topKeywords.map(term => term.term)
      });
    }

    // Number formats do not establish that a sender is VoIP or fraudulent.
    // Only operator-supplied line metadata may add a line-type risk signal.
    const lineType = input.senderLineType || detectLineType(sender);
    if (input.lineTypeVerified === true && lineType === 'VoIP') {
      score += weights.verifiedVoip;
      triggerReasons.push({ signal: 'VERIFIED_VOIP_ORIGIN', weight: weights.verifiedVoip, detail: 'Operator-supplied metadata identifies a VoIP origin.' });
    }

    // Message velocity is used only when real or explicitly simulated metadata is supplied.
    const velocity = Number.isFinite(input.velocityPerHour) ? Math.max(0, input.velocityPerHour) : null;
    if (velocity !== null) {
      if (velocity > SCORING_CONFIG.velocity.highAbove) {
        score += weights.velocityHigh;
        triggerReasons.push({ signal: 'VELOCITY_SPIKE', weight: weights.velocityHigh, detail: `${velocity} events per hour in supplied metadata.` });
      } else if (velocity > 20) {
        score += weights.velocityModerate;
        triggerReasons.push({ signal: 'ELEVATED_VELOCITY', weight: weights.velocityModerate, detail: `${velocity} events per hour in supplied metadata.` });
      }
    }

    const urgentMatches = nlp.contextLabel === 'benign' ? [] : nlp.urgencyMatches;
    const urgentContribution = Math.min(weights.urgencyMax, urgentMatches.length * weights.urgencyPerMarker);
    score += urgentContribution;
    if (urgentMatches.length) {
      triggerReasons.push({ signal: 'URGENT_TONE', weight: urgentContribution, detail: `${urgentMatches.length} urgency indicator(s): ${urgentMatches.join(', ')}` });
    }

    if (nlp.contextLabel === 'phishing') {
      score += weights.phishingContext;
      triggerReasons.push({ signal: 'REWARD_OR_PHISHING_CONTEXT', weight: weights.phishingContext, detail: 'Reward or lure language appears in a suspicious message context; verify the sender and destination independently.' });
    }
    if (nlp.contextLabel === 'impersonation') {
      score += weights.impersonationContext;
      triggerReasons.push({ signal: 'ACCOUNT_IMPERSONATION_CONTEXT', weight: weights.impersonationContext, detail: 'Account or banking language is paired with a verification, lockout or link prompt. Verify through an official channel.' });
    }

    if (nlp.credentialRequest) {
      score += weights.credentialRequest;
      triggerReasons.push({ signal: 'CREDENTIAL_REQUEST', weight: weights.credentialRequest, detail: 'The message appears to ask the recipient to disclose or enter a sensitive credential.' });
      if (urgentMatches.length > 0) score += weights.credentialRequestWithUrgency;
    }
    if (nlp.moneyRequest && urgentMatches.length > 0) {
      score += weights.urgentMoneyRequest;
      triggerReasons.push({ signal: 'URGENT_MONEY_REQUEST', weight: weights.urgentMoneyRequest, detail: 'The message urgently asks the recipient to send or transfer money. Verify the request through a separate trusted channel.' });
    }

    if (type === 'call' && duration !== null && duration >= 0 && duration < 5 && nlp.credentialRequest) {
      score += weights.shortCallCredentialRequest;
      triggerReasons.push({ signal: 'SHORT_CALL_WITH_CREDENTIAL_REQUEST', weight: weights.shortCallCredentialRequest, detail: `Short call (${duration}s) combined with a credential request.` });
    }

    const normalizedSender = normalizePhoneNumber(sender);
    const blacklist = Store.get(KEYS.blacklist);
    const blacklistMatch = blacklist.find(entry => normalizePhoneNumber(entry.number) === normalizedSender);
    if (blacklistMatch) {
      score += weights.localWatchlistMatch;
      triggerReasons.push({ signal: 'LOCAL_DEMO_WATCHLIST_MATCH', weight: weights.localWatchlistMatch, detail: 'Sender matches an entry in this browser’s local demonstration watchlist.' });
    }

    const consortium = Store.get(KEYS.consortiumList);
    const consortiumMatch = consortium.find(entry => normalizePhoneNumber(entry.number) === normalizedSender);
    if (consortiumMatch) {
      score += weights.localDemoListMatch;
      triggerReasons.push({ signal: 'LOCAL_DEMO_LIST_MATCH', weight: weights.localDemoListMatch, detail: 'Sender matches an entry in this browser’s local demonstration list.' });
    }

    const riskScore = Math.min(SCORING_CONFIG.maxScore, Math.round(score));
    let recommendedAction, verdict, verdictClass;
    if (riskScore >= SCORING_CONFIG.thresholds.blockRecommended) { recommendedAction = 'BLOCK'; verdict = 'BLOCK_RECOMMENDED'; verdictClass = 'blocked'; }
    else if (riskScore >= SCORING_CONFIG.thresholds.warning) { recommendedAction = 'WARN'; verdict = 'WARNING'; verdictClass = 'warning'; }
    else { recommendedAction = 'ALLOW'; verdict = 'SAFE'; verdictClass = 'safe'; }

    let threatCategory = 'Safe';
    if (recommendedAction !== 'ALLOW') {
      if (nlp.contextLabel === 'phishing' || nlp.contextLabel === 'credential_theft') threatCategory = 'SMS Phishing';
      else if (nlp.contextLabel === 'impersonation') threatCategory = 'Impersonation';
      else if (type === 'call') threatCategory = 'Suspicious Call';
      else threatCategory = 'Suspicious Message';
    }

    return {
      risk_score: riskScore,
      recommended_action: recommendedAction,
      verdict,
      verdictClass,
      threatCategory,
      lineType,
      velocity,
      nlp,
      trigger_reasons: triggerReasons,
      score_breakdown: {
        rawTotal: Math.round(score), cappedScore: riskScore, configVersion: SCORING_CONFIG.version,
        components: triggerReasons.map(reason => ({ signal: reason.signal, points: reason.weight }))
      },
      explanation: {
        matchedTerms: nlp.triggers.map(term => term.term),
        evidenceSentences: nlp.evidenceSentences,
        limitations: nlp.reviewNotes,
        scoreMeaning: 'Heuristic score out of 100; not a probability or measured accuracy.'
      },
      timestamp: new Date().toISOString()
    };
  }
  function detectLineType(number) {
    if (!number) return 'unknown';
    const normalized = String(number).replace(/[\s()-]/g, '');
    if (/^(?:09|07)\d{8}$/.test(normalized) || /^(?:\+251|251)9\d{8}$/.test(normalized)) return 'mobile';
    if (/^011\d{7}$/.test(normalized) || /^(?:\+251|251)11\d{7}$/.test(normalized)) return 'fixed_line';
    if (/^\+\d{8,15}$/.test(normalized)) return 'international';
    return 'unknown';
  }
  function simulateVelocity(sender) {
    const hash = (sender || '').split('').reduce((a, c) => a + c.charCodeAt(0) * 7, 0);
    const base = hash % 80;
    // Add some randomness
    return base + Math.floor(Math.random() * 15);
  }

  // ── STRUCTURED JSON RESPONSE BUILDER ────────────────────────────────
  function buildJSONResponse(input, result) {
    return JSON.stringify({
      request_id: genId(),
      timestamp: result.timestamp,
      sender: { number: input.sender, line_type: result.lineType, velocity_per_hr: result.velocity },
      communication: { type: input.type, content_length: (input.text || '').length, duration_sec: input.duration ?? null },
      nlp_analysis: {
        detected_language: result.nlp.language,
        language_confidence: result.nlp.languageConfidence,
        context: result.nlp.contextLabel,
        context_confidence: result.nlp.contextConfidence,
        heuristic_confidence: result.nlp.heuristicConfidence,
        trigger_count: result.nlp.triggerCount,
        detected_terms: result.nlp.triggers.map(t => ({ term: t.term, weight: t.weight, category: t.category, language: t.language })),
        evidence_sentences: result.nlp.evidenceSentences,
        review_notes: result.nlp.reviewNotes
      },
      risk_score: result.risk_score,
      recommended_action: result.recommended_action,
      verdict: result.verdict === 'BLOCKED' ? 'BLOCK_RECOMMENDED' : result.verdict,
      execution_status: 'NOT_EXECUTED',
      threat_category: result.threatCategory,
      trigger_reasons: result.trigger_reasons,
      mitigation: result.recommended_action === 'BLOCK' ? 'Refer for authorized human review. Do not block or restrict a real subscriber based only on this prototype score.'
        : result.recommended_action === 'WARN' ? 'Allow with warning, monitor sender for 24h, log for review'
        : 'Allow communication, no action required'
    }, null, 2);
  }

  // ── CDR / SMS METADATA INGESTION WORKER ──────────────────────────────
  function generateCDR() {
    const cellTowers = ['ADD-001', 'ADD-002', 'ADN-003', 'DRD-004', 'BJD-005', 'MKLL-006', 'HWR-007', 'GMR-008'];
    const imsiPrefix = '636014';
    const imeiPrefix = '35';
    const types = ['call', 'sms'];
    const sampleTexts = [
      'Your telebirr OTP is 123456',
      'Congratulations! You won 50000 Birr telebirr reward. Claim now',
      'Urgent: Your account will be suspended. Send PIN to verify',
      'Hello, how are you today?',
      'ድልዎ! 10000 ብር አሸንፈዋል. ለማግኘት ቅናትዎን ይግቡ',
      'Meeting at 3pm tomorrow',
      'telebirr PIN verification required immediately',
      'Free 10GB data for ethio telecom customers. Click here',
      'አስቸኳይ ገንዘብ ያስፈልገናል',
      'Your package expires today. Renew now',
      'dhibbantaa maallaqa sirra ergaa pinsirma kee ergi',
      'Call me back when free',
      'ብኸበር ኣካውንትካ ክቕርብ ኢሉ ኣሎ',
      'Verify your account or it will be blocked',
      'Winner! Claim your telebirr cash reward'
    ];
    const senders = ['0912345678', '0987654321', '0712345678', '0119876543', '+14455551234', '0998877665', '0955443322', '0112233445'];

    const sender = senders[Math.floor(Math.random() * senders.length)];
    const text = sampleTexts[Math.floor(Math.random() * sampleTexts.length)];
    const type = types[Math.floor(Math.random() * types.length)];
    // Reuse a small synthetic identity pool so demo anomaly scenarios can be reproduced.
    const imsi = imsiPrefix + String(Math.floor(Math.random() * 4) + 1).padStart(7, '0');
    const imei = imeiPrefix + String(Math.floor(Math.random() * 3) + 1).padStart(11, '0');
    const towerId = cellTowers[Math.floor(Math.random() * cellTowers.length)];
    const duration = type === 'call' ? Math.floor(Math.random() * 60) + 1 : null;
    const now = Date.now();
    const ts = new Date(now).toISOString();

    return {
      id: genId(),
      sender, type, text, duration,
      imsi, imei, cellTower: towerId,
      velocityPerHour: Math.floor(Math.random() * 80),
      timestamp: ts,
      isCDR: true
    };
  }

  // ── ANOMALY DETECTION ────────────────────────────────────────────────
  function detectAnomalies(cdr, recentCDRs) {
    const anomalies = [];
    const elapsed = event => new Date(cdr.timestamp).getTime() - new Date(event.timestamp).getTime();
    const sameSubscriber = recentCDRs.filter(event => event.imsi === cdr.imsi && elapsed(event) >= 0);

    const sameIMSI = sameSubscriber.filter(event => elapsed(event) < 300000);
    if (sameIMSI.length > 10) anomalies.push({
      type: 'VELOCITY_SPIKE',
      severity: 'high',
      detail: `${sameIMSI.length} synthetic events from the same IMSI within five minutes.`
    });

    const recentTowers = sameSubscriber.filter(event => elapsed(event) < 120000);
    const otherTowers = [...new Set(recentTowers.map(event => event.cellTower).filter(tower => tower && tower !== cdr.cellTower))];
    if (otherTowers.length > 0) anomalies.push({
      type: 'TOWER_CHANGE_REVIEW',
      severity: 'medium',
      detail: `Multiple tower IDs (${cdr.cellTower}, ${otherTowers.join(', ')}) appear within two minutes. This needs geographic and mobility context; it is not proof of impossible travel.`
    });

    const sameIMSIDiffIMEI = sameSubscriber.filter(event => event.imei && cdr.imei && event.imei !== cdr.imei);
    if (sameIMSIDiffIMEI.length > 2) anomalies.push({
      type: 'IMEI_CHANGE_REVIEW',
      severity: 'medium',
      detail: `${sameIMSIDiffIMEI.length} differing IMEI values were observed for the same synthetic IMSI; validate device-change context.`
    });

    return anomalies;
  }
  function generateCase(tx) {
    const risk = scoreRisk(tx);
    if (risk.risk_score < 70) return null;

    // Simulate caller history
    const history = Store.get(KEYS.traffic).filter(t => t.sender === tx.sender && t.id !== tx.id).slice(0, 10);
    const priorFlags = history.filter(t => t.verdict === 'WARNING' || t.verdict === 'BLOCKED' || t.verdict === 'BLOCK_RECOMMENDED');

    // Cross-reference scam alerts
    const bl = Store.get(KEYS.blacklist);
    const blMatch = bl.find(b => b.number === tx.sender);
    const reports = Store.get(KEYS.userReports);
    const reportMatch = reports.find(r => normalizePhoneNumber(r.number) === normalizePhoneNumber(tx.sender));

    // Generate plain-language summary
    const termList = risk.nlp.triggers.slice(0, 5).map(t => `"${t.term}" (${t.language})`).join(', ');
    const summary = `This ${tx.type === 'call' ? 'voice call' : 'SMS message'} from ${tx.sender} scored ${risk.risk_score}% fraud risk. ` +
      `The NLP pipeline detected ${risk.nlp.triggerCount} suspicious term(s): ${termList || 'none'}. ` +
      'The sender line is classified as ' + risk.lineType + (risk.velocity === null ? '. ' : ' with a message velocity of ' + risk.velocity + ' per hour. ') +
      (priorFlags.length > 0 ? `The sender has ${priorFlags.length} prior flag(s) in the system. ` : '') +
      (blMatch ? `The sender is present in the user-reported blacklist with reason: "${blMatch.reason}". ` : '') +
      (reportMatch ? `The sender has ${reportMatch.reportCount} user report(s) filed against it. ` : '') +
      `Recommended action: ${risk.recommended_action}.`;

    // Draft mitigation strategy
    let mitigation;
    if (risk.recommended_action === 'BLOCK') {
      mitigation = `1. Refer the sample incident to an authorized analyst for human review.\n` +
        `2. Verify the sender through independently obtained official contact details.\n` +
        `3. Advise the recipient never to disclose PINs, OTPs, or passwords.\n` +
        `4. Preserve only necessary evidence under the operator's privacy and retention rules.\n` +
        `5. Do not block a real number or freeze transactions based only on this heuristic score.`;
    } else {
      mitigation = `1. Place the sample incident in a review queue.\n` +
        `2. Check additional verified signals before taking action.\n` +
        `3. Provide general anti-phishing guidance to the recipient.\n` +
        `4. Reassess after an authorized analyst reviews the evidence.`;
    }

    return {
      caseId: 'CASE-' + Date.now().toString(36).toUpperCase(),
      transactionId: tx.id || genId(),
      sender: tx.sender,
      riskScore: risk.risk_score,
      threatCategory: risk.threatCategory,
      language: risk.nlp.language,
      triggerReasons: risk.trigger_reasons,
      nlpSummary: risk.nlp,
      callerHistory: history.map(h => ({ id: h.id, timestamp: h.timestamp, verdict: h.verdict, riskScore: h.riskScore })),
      priorFlags: priorFlags.length,
      blacklistMatch: !!blMatch,
      userReports: reportMatch ? reportMatch.reportCount : 0,
      summary,
      mitigation,
      status: 'OPEN',
      createdAt: new Date().toISOString(),
      anomalies: tx.anomalies || []
    };
  }

  // ── CONSORTIUM BLACKLIST SYNC ────────────────────────────────────────
  function anonymizeEntity(number) {
    // Demonstration-only 32-bit hash. It is NOT SHA-256 and is NOT privacy-safe.
    let hash = 0;
    const value = String(number || '');
    for (let i = 0; i < value.length; i++) hash = ((hash << 5) - hash + value.charCodeAt(i)) | 0;
    return 'DEMO-HASH:' + (hash >>> 0).toString(16).padStart(8, '0');
  }
  function seedConsortium() {
    const existing = Store.get(KEYS.consortiumList);
    if (existing.length > 0) return;
    const seeds = [
      { id: genId(), number: '+14455551234', hash: anonymizeEntity('+14455551234'), entityType: 'compromised_voip_proxy', region: 'INTL', riskLevel: 92, sharedBy: 'Consortium-KE', date: '2025-01-10' },
      { id: genId(), number: '0119876543', hash: anonymizeEntity('0119876543'), entityType: 'known_mule_account', region: 'ADD', riskLevel: 85, sharedBy: 'Consortium-ET', date: '2025-01-08' },
      { id: genId(), number: '+2348001234', hash: anonymizeEntity('+2348001234'), entityType: 'synthetic_identity', region: 'INTL', riskLevel: 88, sharedBy: 'Consortium-NG', date: '2025-01-12' },
      { id: genId(), number: '0712345678', hash: anonymizeEntity('0712345678'), entityType: 'known_mule_account', region: 'DRD', riskLevel: 80, sharedBy: 'Consortium-ET', date: '2025-01-05' },
      { id: genId(), number: '+2547009988', hash: anonymizeEntity('+2547009988'), entityType: 'compromised_voip_proxy', region: 'INTL', riskLevel: 90, sharedBy: 'Consortium-KE', date: '2025-01-14' }
    ];
    Store.set(KEYS.consortiumList, seeds);
  }

  function syncToConsortium(number, riskScore, entityType) {
    const list = Store.get(KEYS.consortiumList);
    const entry = {
      id: genId(),
      number,
      hash: anonymizeEntity(number),
      entityType: entityType || 'flagged_fraud_signal',
      region: 'ET',
      riskLevel: riskScore,
      sharedBy: 'FTI-Local',
      date: new Date().toISOString().slice(0, 10)
    };
    list.unshift(entry);
    Store.set(KEYS.consortiumList, list.slice(0, 200));
    return entry;
  }

  function checkConsortium(number) {
    const list = Store.get(KEYS.consortiumList);
    const normalized = normalizePhoneNumber(number);
    return list.find(e => normalizePhoneNumber(e.number) === normalized) || null;
  }

  // ── RULES LAB (SHADOW MODE) ──────────────────────────────────────────
  const DEFAULT_RULES = [
    { id: 'rule-001', name: 'Credential Keyword Block', condition: 'keyword_match("pin","otp","password","telebirr")', threshold: 70, action: 'BLOCK', enabled: true, active: false },
    { id: 'rule-002', name: 'VoIP + Urgent Tone', condition: 'line_type == "VoIP" AND urgency_count >= 2', threshold: 60, action: 'BLOCK', enabled: true, active: false },
    { id: 'rule-003', name: 'Velocity Spike Alert', condition: 'velocity > 50', threshold: 55, action: 'WARN', enabled: true, active: false },
    { id: 'rule-004', name: 'International Sender Flag', condition: 'line_type == "international"', threshold: 40, action: 'WARN', enabled: true, active: false },
    { id: 'rule-005', name: 'Reward/Lottery Phishing', condition: 'keyword_match("reward","winner","congratulations")', threshold: 50, action: 'WARN', enabled: true, active: false },
    { id: 'rule-006', name: 'Blacklist Auto-Block', condition: 'blacklist_match == true', threshold: 75, action: 'BLOCK', enabled: true, active: false }
  ];

  function getRules() {
    return Store.get(KEYS.rules).length > 0 ? Store.get(KEYS.rules) : DEFAULT_RULES;
  }

  function saveRule(rule) {
    const rules = getRules();
    const idx = rules.findIndex(r => r.id === rule.id);
    if (idx >= 0) rules[idx] = rule;
    else rules.push({ ...rule, id: rule.id || genId() });
    Store.set(KEYS.rules, rules);
    if (global.FraudXCloud) global.FraudXCloud.saveRule(rule).catch(error => console.error('Could not save rule to cloud:', error));
    return rules;
  }

  function deleteRule(id) {
    const rules = getRules().filter(r => r.id !== id);
    Store.set(KEYS.rules, rules);
    if (global.FraudXCloud) global.FraudXCloud.deleteRule(id).catch(error => console.error('Could not delete cloud rule:', error));
    return rules;
  }

  function evaluateRuleCondition(condition, tx, risk) {
    const clauses = String(condition || '').split(/\s+AND\s+/i).map(part => part.trim()).filter(Boolean);
    if (!clauses.length) return { supported: false, matched: false, error: 'Condition is empty.' };
    const velocity = Number.isFinite(tx.velocityPerHour) ? tx.velocityPerHour : Number.isFinite(tx.velocity) ? tx.velocity : risk.velocity;
    const lineType = tx.lineType || risk.lineType;
    const urgencyCount = risk.nlp.urgencyMatches.length;
    const blacklistMatch = Store.get(KEYS.blacklist).some(entry => normalizePhoneNumber(entry.number) === normalizePhoneNumber(tx.sender));

    for (const clause of clauses) {
      let m = clause.match(/^keyword_match\((.*)\)$/i);
      if (m) {
        const terms = [...m[1].matchAll(/["']([^"']+)["']/g)].map(x => x[1]);
        if (!terms.length) return { supported: false, matched: false, error: 'keyword_match needs quoted terms.' };
        if (!terms.some(term => containsTerm(tx.text || '', term))) return { supported: true, matched: false };
        continue;
      }
      m = clause.match(/^velocity\s*(>=|<=|>|<|==)\s*(\d+(?:\.\d+)?)$/i);
      if (m) {
        const n = Number(m[2]);
        const ok = m[1] === '>' ? velocity > n : m[1] === '>=' ? velocity >= n :
          m[1] === '<' ? velocity < n : m[1] === '<=' ? velocity <= n : velocity === n;
        if (!ok) return { supported: true, matched: false };
        continue;
      }
      m = clause.match(/^line_type\s*==\s*["']?([a-z_]+)["']?$/i);
      if (m) {
        if (String(lineType).toLowerCase() !== m[1].toLowerCase()) return { supported: true, matched: false };
        continue;
      }
      m = clause.match(/^urgency_count\s*(>=|<=|>|<|==)\s*(\d+)$/i);
      if (m) {
        const n = Number(m[2]);
        const ok = m[1] === '>' ? urgencyCount > n : m[1] === '>=' ? urgencyCount >= n :
          m[1] === '<' ? urgencyCount < n : m[1] === '<=' ? urgencyCount <= n : urgencyCount === n;
        if (!ok) return { supported: true, matched: false };
        continue;
      }
      m = clause.match(/^blacklist_match\s*==\s*(true|false)$/i);
      if (m) {
        if (blacklistMatch !== (m[1].toLowerCase() === 'true')) return { supported: true, matched: false };
        continue;
      }
      return { supported: false, matched: false, error: 'Unsupported condition: ' + clause };
    }
    return { supported: true, matched: true };
  }

  function runShadowTest(rule) {
    const logs = Store.get(KEYS.traffic);
    if (!logs.length) return { tested: 0, matched: 0, wouldBlock: 0, wouldWarn: 0, groundTruthAvailable: false };
    if (!rule || !rule.enabled) return { tested: logs.length, matched: 0, wouldBlock: 0, wouldWarn: 0, groundTruthAvailable: false, error: 'Rule is disabled.' };
    let matched = 0, blocked = 0, warned = 0;
    for (const tx of logs) {
      const risk = scoreRisk({
        sender: tx.sender, type: tx.type, text: tx.text, duration: tx.duration,
        velocityPerHour: Number.isFinite(tx.velocityPerHour) ? tx.velocityPerHour : tx.velocity,
        senderLineType: tx.lineType
      });
      const condition = evaluateRuleCondition(rule.condition, tx, risk);
      if (!condition.supported) return { tested: logs.length, matched: 0, wouldBlock: 0, wouldWarn: 0, groundTruthAvailable: false, error: condition.error };
      if (!condition.matched || risk.risk_score < Number(rule.threshold || 0)) continue;
      matched++;
      if (rule.action === 'BLOCK') blocked++;
      else if (rule.action === 'WARN') warned++;
    }
    return {
      tested: logs.length, matched, wouldBlock: blocked, wouldWarn: warned, groundTruthAvailable: false,
      note: 'Rule-match counts only. There is no labeled ground truth, so accuracy, precision, recall and false-positive rate cannot be calculated.'
    };
  }

  // ── USER REPORTING ───────────────────────────────────────────────────
  function submitReport(report) {
    const reports = Store.get(KEYS.userReports);
    const submittedNumber = normalizePhoneNumber(report.number);
    const existing = reports.find(entry => normalizePhoneNumber(entry.number) === submittedNumber);
    const newReport = {
      text: String(report.messageText || '').slice(0, 2000),
      date: new Date().toISOString(),
      reporter: String(report.reporterName || 'anonymous').slice(0, 80),
      status: 'pending'
    };

    if (existing) {
      existing.reportCount = (existing.reportCount || 1) + 1;
      existing.reports = existing.reports || [];
      existing.reports.push(newReport);
    } else {
      reports.unshift({
        id: genId(),
        number: submittedNumber,
        reportCount: 1,
        category: report.category || 'scam_attempt',
        reports: [newReport],
        date: new Date().toISOString(),
        status: 'pending'
      });
    }

    Store.set(KEYS.userReports, reports.slice(0, 500));
    // Community reports are unverified. Never auto-blacklist from report volume alone.
    return existing || reports[0];
  }
  function addToBlacklist(number, reason, source) {
    const bl = Store.get(KEYS.blacklist);
    if (!bl.find(b => normalizePhoneNumber(b.number) === normalizePhoneNumber(number))) {
      const entry = {
        id: genId(),
        number: normalizePhoneNumber(number),
        reason,
        source: source || 'system',
        date: new Date().toISOString().slice(0, 10),
        addedAt: new Date().toISOString()
      };
      bl.unshift(entry);
      Store.set(KEYS.blacklist, bl.slice(0, 500));
      if (global.FraudXCloud) global.FraudXCloud.saveBlacklist(entry).catch(error => console.error('Could not save watchlist entry to cloud:', error));
    }
    return bl;
  }

  // ── SEED DATA ────────────────────────────────────────────────────────
  function seedTraffic() {
    if (Store.get(KEYS.traffic).length > 0) return;
    const examples = [
      ['0912345678', 'sms', 'Your telebirr OTP is 847392. Do not share it with anyone.'],
      ['+14455551234', 'sms', 'Congratulations! You won 50000 Birr telebirr reward. Claim now'],
      ['0119876543', 'call', 'Urgent: Your account will be suspended. Send PIN to verify'],
      ['0987654321', 'sms', 'Meeting at 3pm tomorrow'],
      ['0712345678', 'sms', 'ድልዎ! 10000 ብር አሸንፈዋል. ለማግኘት ቅናትዎን ይግቡ'],
      ['0955443322', 'call', 'Hello, how are you today?'],
      ['0998877665', 'sms', 'Free 10GB data for ethio telecom customers. Click here to claim'],
      ['0112233445', 'call', 'Verify your account or it will be blocked']
    ];
    const seed = examples.map(([sender, type, text], index) => {
      const result = scoreRisk({ sender, type, text });
      return {
        id: genId(), sender, type, text, duration: type === 'call' ? 8 : null,
        timestamp: new Date(Date.now() - (index + 1) * 3600000).toISOString(),
        riskScore: result.risk_score, verdict: result.verdict, verdictClass: result.verdictClass,
        threatCategory: result.threatCategory, lineType: result.lineType, velocity: null,
        nlp: { language: result.nlp.language, contextLabel: result.nlp.contextLabel, triggerCount: result.nlp.triggerCount },
        triggers: result.trigger_reasons, synthetic: true
      };
    });
    Store.set(KEYS.traffic, seed);
  }

  function refreshTrafficScores() {
    const records = Store.get(KEYS.traffic);
    if (!records.length) return;
    Store.set(KEYS.traffic, records.map(tx => {
      const result = scoreRisk({
        sender: tx.sender, type: tx.type, text: tx.text, duration: tx.duration,
        velocityPerHour: Number.isFinite(tx.velocityPerHour) ? tx.velocityPerHour : tx.velocity,
        senderLineType: tx.lineType
      });
      return {
        ...tx, riskScore: result.risk_score, verdict: result.verdict, verdictClass: result.verdictClass,
        threatCategory: result.threatCategory, lineType: result.lineType,
        nlp: { language: result.nlp.language, contextLabel: result.nlp.contextLabel, triggerCount: result.nlp.triggerCount },
        triggers: result.trigger_reasons
      };
    }));
  }

  // ── NAVIGATION ───────────────────────────────────────────────────────
  const PAGES = [
    { href: 'index.html', label: 'Home', icon: 'M3 12l9-9 9 9M5 10v10h14V10' },
    { href: 'simulation.html', label: 'Interceptor', icon: 'M12 6v6l4 2m6-2a10 10 0 11-20 0 10 10 0 0120 0z' },
    { href: 'dashboard.html', label: 'Dashboard', icon: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z' },
    { href: 'report.html', label: 'Report', icon: 'M12 9v2m0 4h.01M5 19h14a2 2 0 001.7-3l-4-7a2 2 0 00-3.4 0l-4 7A2 2 0 005 19z' },
    { href: 'investigations.html', label: 'Investigations', icon: 'M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z' },
    { href: 'cdr-stream.html', label: 'CDR Stream', icon: 'M13 10V3L4 14h7v7l9-11h-7z' },
    { href: 'consortium.html', label: 'Consortium', icon: 'M17 20h5v-2a4 4 0 00-3-3.87M9 20H4v-2a4 4 0 013-3.87m6-1.13a4 4 0 10-4-4' },
    { href: 'rules-lab.html', label: 'Rules Lab', icon: 'M10.3 3.3l6.4 6.4a1 1 0 010 1.4l-7.6 7.6a1 1 0 01-.7.3H4a1 1 0 01-1-1v-3.4a1 1 0 01.3-.7l7.6-7.6a1 1 0 011.4 0z' }
  ];

  function buildNav(currentPage) {
    let nav = document.createElement('nav');
    nav.className = 'navbar';
    nav.innerHTML = `
      <div class="nav-brand" onclick="location.href='index.html'">
        <svg width="28" height="28" viewBox="0 0 28 28" fill="none">
          <path d="M14 2L4 6v6c0 6 4 10 10 14 6-4 10-8 10-14V6L14 2z" fill="url(#navGrad)" stroke="#0ad9b9" stroke-width="1.5"/>
          <path d="M10 14l3 3 5-5" stroke="#fff" stroke-width="2" fill="none" stroke-linecap="round" stroke-linejoin="round"/>
          <defs><linearGradient id="navGrad" x1="0" y1="0" x2="28" y2="28"><stop offset="0" stop-color="#0a5c5c"/><stop offset="1" stop-color="#063a3a"/></linearGradient></defs>
        </svg>
        <span>Fraud Interceptor</span>
      </div>
      <button class="nav-toggle" onclick="document.querySelector('.nav-links').classList.toggle('open')">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M3 12h18M3 18h18"/></svg>
      </button>
      <div class="nav-links">
        ${PAGES.map(p => `<a href="${p.href}" class="${p.href === currentPage ? 'active' : ''}">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="${p.icon}"/></svg>
          <span>${p.label}</span>
        </a>`).join('')}
      </div>
    `;
    document.body.insertBefore(nav, document.body.firstChild);
  }

  // ── SVG CHART RENDERERS ──────────────────────────────────────────────
  function donutChart(data, target) {
    const total = data.reduce((s, d) => s + d.value, 0) || 1;
    let offset = 0;
    const radius = 70, stroke = 24, circumference = 2 * Math.PI * radius;
    let segments = '';
    data.forEach((d, i) => {
      const pct = d.value / total;
      const len = pct * circumference;
      segments += `<circle cx="90" cy="90" r="${radius}" fill="none" stroke="${d.color}" stroke-width="${stroke}" stroke-dasharray="${len} ${circumference - len}" stroke-dashoffset="${-offset}" transform="rotate(-90 90 90)" style="transition:stroke-dasharray 0.6s ease"/>`;
      offset += len;
    });
    const center = data.reduce((s, d) => s + d.value, 0);
    target.innerHTML = `<svg viewBox="0 0 180 180" width="100%" height="200">${segments}<text x="90" y="85" text-anchor="middle" fill="#e2e8f0" font-size="28" font-weight="700">${center}</text><text x="90" y="105" text-anchor="middle" fill="#64748b" font-size="11">Total Events</text></svg>`;
  }

  function barChart(data, target) {
    const max = Math.max(...data.map(d => d.value), 1);
    const barW = 40, gap = 16, chartH = 160, baseY = 180;
    let bars = '';
    data.forEach((d, i) => {
      const h = (d.value / max) * chartH;
      const x = i * (barW + gap) + 10;
      bars += `<rect x="${x}" y="${baseY - h}" width="${barW}" height="${h}" rx="4" fill="${d.color}" style="transition:height 0.5s ease"/>`;
      bars += `<text x="${x + barW / 2}" y="${baseY + 16}" text-anchor="middle" fill="#94a3b8" font-size="10">${d.label}</text>`;
      bars += `<text x="${x + barW / 2}" y="${baseY - h - 6}" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">${d.value}</text>`;
    });
    target.innerHTML = `<svg viewBox="0 0 ${data.length * (barW + gap) + 20} 200" width="100%" height="200">${bars}<line x1="0" y1="${baseY}" x2="${data.length * (barW + gap) + 20}" y2="${baseY}" stroke="#1e3a3a" stroke-width="1"/></svg>`;
  }

  function lineChart(data, target) {
    if (data.length < 2) { target.innerHTML = '<div class="empty-state">Not enough data points</div>'; return; }
    const max = Math.max(...data, 100);
    const w = 100, h = 150, chartH = 120;
    const pts = data.map((v, i) => {
      const x = (i / (data.length - 1)) * w * 9 + 10;
      const y = chartH - (v / max) * chartH + 15;
      return `${x},${y}`;
    }).join(' ');
    const area = pts.split(' ').map((p, i) => p).join(' ');
    target.innerHTML = `<svg viewBox="0 0 ${w * 10} 160" width="100%" height="180">
      <defs><linearGradient id="lineGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#0ad9b9" stop-opacity="0.4"/><stop offset="1" stop-color="#0ad9b9" stop-opacity="0"/></linearGradient></defs>
      <polyline points="${pts}" fill="none" stroke="#0ad9b9" stroke-width="2"/>
      <polygon points="${pts} ${w * 9 + 10},150 10,150" fill="url(#lineGrad)"/>
      ${data.map((v, i) => { const x = (i / (data.length - 1)) * w * 9 + 10; const y = chartH - (v / max) * chartH + 15; return `<circle cx="${x}" cy="${y}" r="3" fill="#0ad9b9"/>`; }).join('')}
    </svg>`;
  }

  // ── STATS HELPER ─────────────────────────────────────────────────────
  function getStats() {
    const traffic = Store.get(KEYS.traffic);
    const total = traffic.length;
    const blocked = traffic.filter(t => t.verdictClass === 'blocked').length;
    const flagged = traffic.filter(t => t.verdictClass === 'warning').length;
    const safe = traffic.filter(t => t.verdictClass === 'safe').length;
    const fraudRate = total > 0 ? Math.round(((blocked + flagged) / total) * 100) : 0;
    return { total, blocked, flagged, safe, fraudRate };
  }

  // ── COUNTER ANIMATION ────────────────────────────────────────────────
  function animateCount(el, target, suffix) {
    if (!el) return;
    let current = 0;
    const step = Math.ceil(target / 30) || 1;
    const timer = setInterval(() => {
      current += step;
      if (current >= target) { current = target; clearInterval(timer); }
      el.textContent = current.toLocaleString() + (suffix || '');
    }, 25);
  }

  // ── INIT ─────────────────────────────────────────────────────────────
  function init(page) {
    buildNav(page);
    seedTraffic();
    seedConsortium();
    refreshTrafficScores();
    if (global.FraudXCloud) {
      global.FraudXCloud.mountUI();
      global.FraudXCloud.init().catch(error => console.error('FraudX cloud initialization failed:', error));
    }
  }

  // ── EXPORT ────────────────────────────────────────────────────────────
  global.FTI = {
    init, Store, KEYS, genId,
    classifyNLP, scoreRisk, buildJSONResponse, escapeHTML, SCORING_CONFIG,
    normalizeText, containsTerm, normalizePhoneNumber, isValidPhoneNumber,
    generateCDR, detectAnomalies,
    generateCase, detectLanguage,
    anonymizeEntity, seedConsortium, syncToConsortium, checkConsortium,
    getRules, saveRule, deleteRule, runShadowTest, evaluateRuleCondition, DEFAULT_RULES,
    submitReport, addToBlacklist,
    donutChart, barChart, lineChart,
    getStats, animateCount, refreshTrafficScores, PAGES,
    Cloud: global.FraudXCloud || null
  };

})(window);
