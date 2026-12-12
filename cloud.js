/* FraudX cloud account and private user-data persistence.
   This module deliberately never stores raw analyzed SMS/call text in fraud_events.
*/
(function (global) {
  'use strict';

  const SDK_URL = 'https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2.120.0';
  let client = null;
  let currentUser = null;
  let ready = false;
  let initPromise = null;
  let authSubscription = null;
  const listeners = new Set();

  function sdkReady() {
    if (global.supabase && typeof global.supabase.createClient === 'function') return Promise.resolve();
    return new Promise((resolve, reject) => {
      const existing = document.querySelector('script[data-fraudx-supabase-sdk]');
      if (existing) {
        existing.addEventListener('load', resolve, { once: true });
        existing.addEventListener('error', reject, { once: true });
        return;
      }
      const script = document.createElement('script');
      script.src = SDK_URL;
      script.async = true;
      script.dataset.fraudxSupabaseSdk = 'true';
      script.onload = resolve;
      script.onerror = () => reject(new Error('Could not load the Supabase JavaScript library.'));
      document.head.appendChild(script);
    });
  }

  function notify() {
    updateAuthUI();
    listeners.forEach((callback) => {
      try { callback({ user: currentUser, ready }); } catch (error) { console.error('FraudX cloud listener failed:', error); }
    });
    document.dispatchEvent(new CustomEvent('fraudx:cloud-change', { detail: { user: currentUser, ready } }));
  }

  function getFTI() { return global.FTI || null; }

  function mergeArray(key, cloudRows) {
    const FTI = getFTI();
    if (!FTI) return;
    const local = FTI.Store.get(FTI.KEYS[key]);
    const localOnly = local.filter((item) => !item.cloudRecord);
    FTI.Store.set(FTI.KEYS[key], [...cloudRows, ...localOnly]);
  }

  // Persist only derived, allow-listed metadata. Never copy message text,
  // evidence sentences, matched terms, or free-form trigger details into the cloud.
  function safeEventAnalysis(record) {
    const nlp = record.nlp || {};
    const languages = ['english', 'amharic', 'oromo', 'tigrinya', 'unknown'];
    const contexts = ['benign', 'phishing', 'credential_theft', 'impersonation', 'pressure_tactic'];
    const triggerReasons = Array.isArray(record.triggers) ? record.triggers.slice(0, 20).map((item) => ({
      signal: String(item && item.signal || 'UNSPECIFIED').slice(0, 80),
      weight: Number.isFinite(Number(item && item.weight)) ? Math.max(0, Math.min(100, Number(item.weight))) : 0
    })) : [];
    return {
      nlp: {
        language: languages.includes(nlp.language) ? nlp.language : 'unknown',
        contextLabel: contexts.includes(nlp.contextLabel) ? nlp.contextLabel : 'unknown',
        triggerCount: Number.isFinite(Number(nlp.triggerCount)) ? Math.max(0, Math.min(100, Number(nlp.triggerCount))) : triggerReasons.length
      },
      trigger_reasons: triggerReasons,
      storage_note: 'Message bodies, evidence sentences, matched terms and free-form trigger details are not stored.'
    };
  }

  function mapEvent(row) {
    const analysis = row.analysis || {};
    return {
      id: row.external_id || row.id,
      cloudId: row.id,
      cloudRecord: true,
      sender: row.sender,
      type: row.communication_type,
      text: row.message_text || '(message text was not saved to the cloud)',
      duration: row.duration_seconds,
      timestamp: row.occurred_at,
      riskScore: row.risk_score,
      verdict: row.verdict,
      verdictClass: row.verdict_class,
      threatCategory: row.threat_category,
      lineType: row.line_type,
      velocity: row.velocity_per_hour,
      nlp: analysis.nlp || {},
      triggers: analysis.trigger_reasons || []
    };
  }

  function mapCase(row) {
    const details = row.details || {};
    return {
      id: row.id,
      cloudId: row.id,
      cloudRecord: true,
      caseId: row.case_ref,
      sender: row.sender,
      riskScore: row.risk_score,
      threatCategory: row.threat_category || 'Unclassified',
      language: details.language || 'unknown',
      triggerReasons: details.triggerReasons || [],
      callerHistory: [],
      priorFlags: details.priorFlags || 0,
      blacklistMatch: !!details.blacklistMatch,
      userReports: details.userReports || 0,
      summary: row.summary || '',
      mitigation: row.mitigation || '',
      status: row.status || 'OPEN',
      createdAt: row.created_at,
      anomalies: []
    };
  }

  function mapRule(row) {
    return {
      id: row.rule_ref,
      cloudId: row.id,
      cloudRecord: true,
      name: row.name,
      condition: row.condition || '',
      threshold: row.threshold,
      action: row.action,
      enabled: row.enabled,
      active: !!(row.config && row.config.active)
    };
  }

  function mapBlacklist(row) {
    return {
      id: row.id,
      cloudId: row.id,
      cloudRecord: true,
      number: row.phone_number,
      reason: row.reason || '',
      source: row.source || 'user',
      date: row.created_at ? row.created_at.slice(0, 10) : ''
    };
  }

  function mapReports(rows) {
    const FTI = getFTI();
    const groups = new Map();
    rows.forEach((row) => {
      const number = row.phone_number;
      const key = FTI ? FTI.normalizePhoneNumber(number) : number;
      if (!groups.has(key)) {
        groups.set(key, {
          id: 'cloud-report-' + row.id,
          number,
          reportCount: 0,
          category: row.category,
          reports: [],
          date: row.created_at,
          status: row.status,
          cloudRecord: true
        });
      }
      const group = groups.get(key);
      group.reportCount += 1;
      group.reports.push({
        cloudId: row.id,
        cloudRecord: true,
        text: row.message_text || '(report text was not saved)',
        date: row.created_at,
        status: row.status
      });
      if (row.created_at > group.date) {
        group.date = row.created_at;
        group.status = row.status;
      }
    });
    return [...groups.values()];
  }

  async function loadUserData() {
    const FTI = getFTI();
    if (!client || !currentUser || !FTI) return;
    const userId = currentUser.id;
    const requests = await Promise.all([
      client.from('fraud_events').select('*').eq('user_id', userId).order('occurred_at', { ascending: false }),
      client.from('scam_reports').select('*').eq('reporter_id', userId).order('created_at', { ascending: false }),
      client.from('investigations').select('*').eq('owner_id', userId).order('created_at', { ascending: false }),
      client.from('fraud_rules').select('*').eq('owner_id', userId).order('created_at', { ascending: false }),
      client.from('blacklist_entries').select('*').eq('owner_id', userId).order('created_at', { ascending: false })
    ]);
    const failed = requests.find((result) => result.error);
    if (failed) throw failed.error;

    // Ignore a late response if the account changed while requests were in flight.
    if (!currentUser || currentUser.id !== userId) return;

    mergeArray('traffic', requests[0].data.map(mapEvent));
    mergeArray('investigations', requests[2].data.map(mapCase));
    mergeArray('rules', requests[3].data.map(mapRule));
    mergeArray('blacklist', requests[4].data.map(mapBlacklist));

    // Merge reports by normalized sender number, preserving browser-only reports.
    const remoteGroups = mapReports(requests[1].data);
    const localGroups = FTI.Store.get(FTI.KEYS.userReports).filter((group) => !group.cloudRecord);
    const byNumber = new Map();
    [...remoteGroups, ...localGroups].forEach((group) => {
      const key = FTI.normalizePhoneNumber(group.number);
      if (!byNumber.has(key)) {
        byNumber.set(key, { ...group, reports: [...(group.reports || [])] });
        return;
      }
      const existing = byNumber.get(key);
      (group.reports || []).forEach((report) => {
        const duplicate = existing.reports.some((item) =>
          (item.cloudId && item.cloudId === report.cloudId) ||
          (!item.cloudId && !report.cloudId && item.date === report.date && item.text === report.text)
        );
        if (!duplicate) existing.reports.push(report);
      });
      existing.reportCount = existing.reports.length;
    });
    FTI.Store.set(FTI.KEYS.userReports, [...byNumber.values()]);
  }

  function clearCloudCache() {
    const FTI = getFTI();
    if (!FTI) return;
    ['traffic', 'investigations', 'rules', 'blacklist'].forEach((key) => {
      const localOnly = FTI.Store.get(FTI.KEYS[key]).filter((item) => !item.cloudRecord);
      FTI.Store.set(FTI.KEYS[key], localOnly);
    });
    const reports = FTI.Store.get(FTI.KEYS.userReports).map((group) => {
      const localReports = (group.reports || []).filter((report) => !report.cloudRecord);
      return { ...group, reports: localReports, reportCount: localReports.length, cloudRecord: false };
    }).filter((group) => group.reportCount > 0);
    FTI.Store.set(FTI.KEYS.userReports, reports);
  }

  function markLocalRecord(key, id, row) {
    const FTI = getFTI();
    if (!FTI) return;
    const list = FTI.Store.get(FTI.KEYS[key]);
    const item = list.find((entry) => entry.id === id || entry.caseId === id || entry.rule_ref === id);
    if (item) {
      item.cloudRecord = true;
      item.cloudId = row.id;
      FTI.Store.set(FTI.KEYS[key], list);
    }
  }

  async function init() {
    if (initPromise) return initPromise;
    initPromise = (async () => {
      const config = global.FraudXConfig || {};
      if (!config.supabaseUrl || !config.supabasePublishableKey) throw new Error('Supabase public configuration is missing.');
      await sdkReady();
      client = global.supabase.createClient(config.supabaseUrl, config.supabasePublishableKey, {
        auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: true }
      });
      const sessionResult = await client.auth.getSession();
      if (sessionResult.error) throw sessionResult.error;
      currentUser = sessionResult.data.session ? sessionResult.data.session.user : null;
      if (currentUser) await loadUserData();
      ready = true;
      notify();
      const subscriptionResult = client.auth.onAuthStateChange((_event, session) => {
        currentUser = session ? session.user : null;
        // Defer database work until after the auth callback returns.
        setTimeout(async () => {
          try {
            if (currentUser) await loadUserData();
            else clearCloudCache();
          } catch (error) {
            console.error('FraudX cloud data refresh failed:', error);
            setStatus('Signed in, but cloud records could not be loaded.');
          }
          notify();
        }, 0);
      });
      authSubscription = subscriptionResult.data.subscription;
      return true;
    })().catch((error) => {
      ready = true;
      console.error('FraudX cloud setup failed:', error);
      setStatus(error.message || 'Cloud setup failed.');
      notify();
      return false;
    });
    return initPromise;
  }

  async function signIn(email, password) {
    if (!client) throw new Error('Cloud connection is not ready yet.');
    const result = await client.auth.signInWithPassword({ email, password });
    if (result.error) throw result.error;
    currentUser = result.data.user;
    await loadUserData();
    notify();
    return result.data;
  }

  async function signUp(email, password) {
    if (!client) throw new Error('Cloud connection is not ready yet.');
    const result = await client.auth.signUp({
      email,
      password,
      options: { emailRedirectTo: 'https://fraudx-pi.vercel.app/' }
    });
    if (result.error) throw result.error;
    if (result.data.session) {
      currentUser = result.data.user;
      await loadUserData();
    }
    notify();
    return result.data;
  }

  async function signOut() {
    if (!client) return;
    const result = await client.auth.signOut();
    if (result.error) throw result.error;
    currentUser = null;
    clearCloudCache();
    notify();
  }

  async function saveTraffic(record) {
    if (!client || !currentUser || !record || record.synthetic || record.isCDR) return { saved: false, reason: 'sign-in-required-or-demo-record' };
    const payload = {
      user_id: currentUser.id,
      external_id: record.id ? String(record.id) : null,
      sender: record.sender,
      communication_type: record.type === 'call' ? 'call' : 'sms',
      message_text: null,
      duration_seconds: Number.isFinite(record.duration) ? record.duration : null,
      occurred_at: record.timestamp || new Date().toISOString(),
      risk_score: Math.max(0, Math.min(100, Number(record.riskScore) || 0)),
      verdict: record.verdict === 'BLOCK_RECOMMENDED' ? 'BLOCK_RECOMMENDED' : (record.verdict || 'SAFE'),
      verdict_class: record.verdictClass || 'safe',
      threat_category: record.threatCategory || 'Safe',
      line_type: record.lineType || null,
      velocity_per_hour: Number.isFinite(record.velocity) ? record.velocity : null,
      analysis: {
        nlp: record.nlp || {},
        trigger_reasons: record.triggers || [],
        storage_note: 'Raw SMS/call text is not stored by default.'
      }
    };
    const result = await client.from('fraud_events').upsert(payload, { onConflict: 'user_id,external_id' }).select().single();
    if (result.error) throw result.error;
    markLocalRecord('traffic', record.id, result.data);
    return { saved: true, id: result.data.id };
  }

  async function saveInvestigation(caseData) {
    if (!client || !currentUser || !caseData || caseData.synthetic) return { saved: false };
    const payload = {
      owner_id: currentUser.id,
      case_ref: caseData.caseId,
      sender: caseData.sender,
      risk_score: Math.max(0, Math.min(100, Number(caseData.riskScore) || 0)),
      threat_category: caseData.threatCategory || null,
      summary: caseData.summary || null,
      mitigation: caseData.mitigation || null,
      status: caseData.status || 'OPEN',
      details: {
        language: caseData.language || 'unknown',
        triggerReasons: caseData.triggerReasons || [],
        priorFlags: caseData.priorFlags || 0,
        blacklistMatch: !!caseData.blacklistMatch,
        userReports: caseData.userReports || 0
      }
    };
    const result = await client.from('investigations').upsert(payload, { onConflict: 'owner_id,case_ref' }).select().single();
    if (result.error) throw result.error;
    markLocalRecord('investigations', caseData.caseId, result.data);
    caseData.cloudRecord = true;
    caseData.cloudId = result.data.id;
    return { saved: true, id: result.data.id };
  }

  async function saveReport(report, saveText) {
    if (!client || !currentUser || !report) return { saved: false, reason: 'sign-in-required' };
    const reports = report.reports || [];
    const pending = reports.filter((item) => !item.cloudRecord);
    const newReport = pending[pending.length - 1];
    if (!newReport) return { saved: false, reason: 'already-saved' };
    const result = await client.from('scam_reports').insert({
      reporter_id: currentUser.id,
      phone_number: report.number,
      category: report.category || 'scam_attempt',
      message_text: saveText ? String(newReport.text || '').slice(0, 2000) : null,
      status: 'pending'
    }).select().single();
    if (result.error) throw result.error;
    newReport.cloudRecord = true;
    newReport.cloudId = result.data.id;
    report.reportCount = reports.length;
    report.cloudRecord = reports.every((item) => item.cloudRecord);
    const FTI = getFTI();
    if (FTI) {
      const list = FTI.Store.get(FTI.KEYS.userReports);
      const item = list.find((entry) => FTI.normalizePhoneNumber(entry.number) === FTI.normalizePhoneNumber(report.number));
      if (item) {
        item.reports = report.reports;
        item.reportCount = report.reportCount;
        item.cloudRecord = report.cloudRecord;
        FTI.Store.set(FTI.KEYS.userReports, list);
      }
    }
    return { saved: true, id: result.data.id };
  }

  async function saveRule(rule) {
    if (!client || !currentUser || !rule) return { saved: false };
    const result = await client.from('fraud_rules').upsert({
      owner_id: currentUser.id,
      rule_ref: rule.id,
      name: rule.name,
      condition: rule.condition || null,
      threshold: Math.max(0, Math.min(100, Number(rule.threshold) || 0)),
      action: rule.action || 'WARN',
      enabled: !!rule.enabled,
      config: { active: !!rule.active }
    }, { onConflict: 'owner_id,rule_ref' }).select().single();
    if (result.error) throw result.error;
    markLocalRecord('rules', rule.id, result.data);
    return { saved: true, id: result.data.id };
  }

  async function deleteRule(ruleRef) {
    if (!client || !currentUser || !ruleRef) return { saved: false };
    const result = await client.from('fraud_rules').delete().eq('owner_id', currentUser.id).eq('rule_ref', ruleRef);
    if (result.error) throw result.error;
    return { saved: true };
  }

  async function saveBlacklist(entry) {
    if (!client || !currentUser || !entry) return { saved: false };
    const FTI = getFTI();
    const number = FTI ? FTI.normalizePhoneNumber(entry.number) : entry.number;
    const result = await client.from('blacklist_entries').upsert({
      owner_id: currentUser.id,
      phone_number: number,
      reason: entry.reason || null,
      source: entry.source || 'user'
    }, { onConflict: 'owner_id,phone_number' }).select().single();
    if (result.error) throw result.error;
    markLocalRecord('blacklist', entry.id, result.data);
    return { saved: true, id: result.data.id };
  }

  function setStatus(message) {
    const target = document.getElementById('fxAuthMessage');
    if (target) target.textContent = message || '';
  }

  function updateAuthUI() {
    const button = document.getElementById('fxAuthButton');
    const status = document.getElementById('fxAuthStatus');
    if (status) status.textContent = currentUser ? currentUser.email : (ready ? 'Local demo mode' : 'Connecting cloud…');
    if (button) {
      button.textContent = currentUser ? 'Sign out' : 'Sign in';
      button.disabled = !ready;
    }
  }

  function mountUI() {
    const nav = document.querySelector('.navbar');
    if (!nav || document.getElementById('fxCloudAuth')) return;
    const wrap = document.createElement('div');
    wrap.id = 'fxCloudAuth';
    wrap.innerHTML = '<div class="fx-auth-row"><span id="fxAuthStatus">Connecting cloud…</span><button type="button" id="fxAuthButton" class="btn btn-sm btn-secondary">Sign in</button></div>';
    nav.appendChild(wrap);

    const style = document.createElement('style');
    style.textContent = `
      #fxCloudAuth{margin-left:auto;padding:0 8px;display:flex;align-items:center;flex:0 0 auto;min-width:max-content}
      .fx-auth-row{display:flex;align-items:center;gap:8px;white-space:nowrap}
      #fxAuthStatus{font-size:11px;color:var(--text-dim);max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:0 1 auto}
      .fx-auth-overlay{position:fixed;inset:0;background:rgba(2,10,14,.82);z-index:10000;display:none;align-items:center;justify-content:center;padding:18px}
      .fx-auth-overlay.open{display:flex}
      .fx-auth-card{width:min(420px,100%);background:var(--bg-card,#102126);border:1px solid var(--border,#29434a);border-radius:14px;padding:24px;box-shadow:0 24px 70px rgba(0,0,0,.45)}
      .fx-auth-card h2{margin:0 0 8px;color:var(--text,#fff);font-size:22px}
      .fx-auth-card p{color:var(--text-dim,#9fb0b5);font-size:13px;line-height:1.5}
      .fx-auth-card label{display:block;color:var(--text-dim,#9fb0b5);font-size:12px;margin:14px 0 6px}
      .fx-auth-card input{width:100%;box-sizing:border-box;padding:12px;border-radius:8px;border:1px solid var(--border,#29434a);background:var(--bg-0,#071316);color:var(--text,#fff);font:inherit}
      .fx-auth-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:18px}
      #fxAuthMessage{min-height:20px;margin-top:12px;color:var(--teal,#0ad9b9);font-size:12px}
      @media(max-width:760px){#fxCloudAuth{width:auto;padding:0;margin-left:auto}.fx-auth-row{gap:6px}#fxAuthStatus{max-width:100px}#fxAuthButton{padding:7px 10px;font-size:12px}}\n      @media(max-width:420px){#fxAuthStatus{display:none}}
    `;
    document.head.appendChild(style);

    const overlay = document.createElement('div');
    overlay.className = 'fx-auth-overlay';
    overlay.id = 'fxAuthOverlay';
    overlay.innerHTML = `
      <div class="fx-auth-card" role="dialog" aria-modal="true" aria-labelledby="fxAuthTitle">
        <h2 id="fxAuthTitle">FraudX account</h2>
        <p>Sign in to save your own reports, analyses, investigations, rules and watchlist across devices. Demo records stay in this browser.</p>
        <form id="fxAuthForm">
          <label for="fxAuthEmail">Email address</label>
          <input id="fxAuthEmail" type="email" autocomplete="email" required maxlength="254">
          <label for="fxAuthPassword">Password</label>
          <input id="fxAuthPassword" type="password" autocomplete="current-password" minlength="8" required>
          <div class="fx-auth-actions">
            <button class="btn btn-primary" id="fxAuthSubmit" type="submit">Sign in</button>
            <button class="btn btn-secondary" id="fxAuthMode" type="button">Create account</button>
            <button class="btn btn-secondary" id="fxAuthClose" type="button">Close</button>
          </div>
          <div id="fxAuthMessage" role="status" aria-live="polite"></div>
        </form>
      </div>`;
    document.body.appendChild(overlay);

    let mode = 'signin';
    const form = document.getElementById('fxAuthForm');
    const modeButton = document.getElementById('fxAuthMode');
    const submitButton = document.getElementById('fxAuthSubmit');
    const title = document.getElementById('fxAuthTitle');
    const password = document.getElementById('fxAuthPassword');
    function updateMode() {
      title.textContent = mode === 'signin' ? 'Sign in to FraudX' : 'Create your FraudX account';
      submitButton.textContent = mode === 'signin' ? 'Sign in' : 'Create account';
      modeButton.textContent = mode === 'signin' ? 'Create account' : 'I already have an account';
      password.autocomplete = mode === 'signin' ? 'current-password' : 'new-password';
      setStatus('');
    }
    function openModal() {
      overlay.classList.add('open');
      document.getElementById('fxAuthEmail').focus();
    }
    function closeModal() { overlay.classList.remove('open'); setStatus(''); }

    document.getElementById('fxAuthButton').addEventListener('click', async () => {
      if (currentUser) {
        try { await signOut(); } catch (error) { setStatus(error.message); }
      } else openModal();
    });
    document.getElementById('fxAuthClose').addEventListener('click', closeModal);
    overlay.addEventListener('click', (event) => { if (event.target === overlay) closeModal(); });
    modeButton.addEventListener('click', () => { mode = mode === 'signin' ? 'signup' : 'signin'; updateMode(); });
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const email = document.getElementById('fxAuthEmail').value.trim();
      const pass = password.value;
      submitButton.disabled = true;
      setStatus(mode === 'signin' ? 'Signing in…' : 'Creating account…');
      try {
        if (mode === 'signin') {
          await signIn(email, pass);
          closeModal();
        } else {
          const result = await signUp(email, pass);
          if (result.session) closeModal();
          else setStatus('Account created. Check your email for the confirmation link before signing in.');
        }
      } catch (error) {
        setStatus(error.message || 'Authentication failed.');
      } finally {
        submitButton.disabled = false;
      }
    });
    updateMode();
    updateAuthUI();
  }

  const Cloud = {
    init,
    mountUI,
    onChange(callback) {
      if (typeof callback !== 'function') return () => {};
      listeners.add(callback);
      if (ready) Promise.resolve().then(() => callback({ user: currentUser, ready }));
      return () => listeners.delete(callback);
    },
    getUser() { return currentUser; },
    getClient() { return client; },
    isAdmin() { return !!(currentUser && currentUser.app_metadata && currentUser.app_metadata.role === 'admin'); },
    isReady() { return ready; },
    isSignedIn() { return !!currentUser; },
    saveTraffic,
    saveInvestigation,
    saveReport,
    saveRule,
    deleteRule,
    saveBlacklist
  };
  global.FraudXCloud = Cloud;
})(window);
