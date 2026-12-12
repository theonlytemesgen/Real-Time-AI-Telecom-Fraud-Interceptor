# FraudX — Technical Audit Report

**Audit date:** 12 December 2026  
**Repository:** `theonlytemesgen/Real-Time-AI-Telecom-Fraud-Interceptor`  
**Deployment project:** Vercel project `fraudx`

## Executive summary

The repository is a multi-page, browser-based demonstration prototype. It is not yet a production telecom fraud-interception service. Its interface and simulated workflows are useful for demonstrating the concept, but it does not ingest live telecom traffic, run a trained ML model, connect to consortium partners, or block real calls, messages, or transactions.

The audit found and corrected several logic, labeling, privacy, and UI defects. The source-level checks now pass. The production deployment build is reported as READY for the latest code checked during this audit. A live browser rendering check could not be completed because automated access to the Vercel deployment returned a login-required response.

## Scope reviewed

All repository entries were checked, including:

- `app.js` — core classification, scoring, storage, demo CDR generation, case summaries, reports, rules, charts, and navigation.
- Eight HTML pages: `index.html`, `simulation.html`, `dashboard.html`, `cdr-stream.html`, `consortium.html`, `investigations.html`, `report.html`, and `rules-lab.html`.
- `style.css`, `README.txt`, and `vibecode-project.json`.
- All three PNG assets.

## Checks performed

| Check | Result |
|---|---|
| `app.js` JavaScript syntax parse | PASS |
| Inline JavaScript in all eight HTML pages | PASS |
| Static DOM ID references | PASS — no missing IDs found after fixes |
| Relative HTML/CSS/JS/image file references | PASS — no missing repository files found |
| CSS brace balance | PASS |
| PNG file signatures | PASS — all three files are valid PNG assets |
| Image references | PASS — all three images are now used by the site |
| Risk-scoring smoke tests | PASS for the listed sample cases |
| Empty shadow-test edge case | PASS — returns zero metrics rather than NaN |
| Three repeated community reports | PASS — no automatic blacklist entry is created |
| Supabase RLS configuration | PASS — all five tables have RLS enabled and owner-scoped policies |
| Supabase security/performance/health checks | No warning-level findings returned |

These are source-level and function-level checks, not a substitute for full browser QA, telecom integration testing, or a formal security assessment.

## Defects corrected

1. **False positives from ordinary OTP messages.** A normal message saying an OTP is present and should not be shared previously received a warning. Credential words alone no longer trigger a credential-theft classification; the current heuristic looks for a contextual request.
2. **Unreliable phone-number classification.** The code previously guessed VoIP/international status using a hash of the phone number. That arbitrary classification has been removed. Number format alone no longer adds a fraud penalty.
3. **Invented traffic velocity.** The user-entered analyzer previously used pseudo-random message velocity. It now uses velocity only when metadata is explicitly supplied. Synthetic CDR records can still provide clearly simulated velocity.
4. **CDR anomaly overstatement.** A change of tower ID is now a review signal, not proof of geographically impossible travel. Event ordering is checked before comparing records. Synthetic identities and timestamps are more consistent for demonstrations.
5. **Misleading hash implementation.** A small 32-bit demonstration hash was labeled SHA-256. The code and interface now identify it as a non-secure demonstration hash and warn that it is not anonymization.
6. **Unverified reports auto-blacklisting numbers.** Three reports previously added a number to the blacklist automatically. Reports are now retained as unverified local submissions and report volume alone does not blacklist a sender.
7. **Case deletion on resolution.** Marking a case resolved previously removed it. It now marks the case `CLOSED`; the open-case counter excludes closed cases. The review status was aligned with the Supabase schema.
8. **Missing dashboard element.** A mismatched blocked-count element ID was repaired.
9. **Missing call duration handling.** Empty duration input is no longer silently converted to zero seconds.
10. **Report input validation.** Sender-number format and message/display-name lengths are checked before saving.
11. **Dynamic HTML rendering.** An HTML-escaping helper was added and applied to user-derived text in report, investigation, dashboard, consortium, simulation, rules, and CDR views.
12. **Misleading product claims.** The interface now explains that the NLP is a rule-based heuristic, case summaries are deterministic, CDRs are synthetic, reports are local, and no real telecom blocking or consortium sync is active.
13. **Broken/placeholder images.** Placeholder SVG sources were replaced with the real repository PNG paths. The three images are now referenced by the homepage and demo consortium page.
14. **Documentation and manifest.** The README now describes the actual prototype and warns against entering real subscriber data. The project manifest now uses the correct root-level image paths and excludes the presentation audio.

## Current website contents

| Page | Current purpose | Current limitation |
|---|---|---|
| Home | Explains FraudX and links to the modules | Describes a prototype, not a live service |
| Interceptor Simulation | Tests sample calls/messages and shows a risk explanation | Rule-based heuristics; no real call/SMS interception |
| Dashboard | Shows local counts, charts, and sample records | Data is stored in the current browser |
| CDR Stream | Generates synthetic CDR records and anomaly examples | No telecom CDR feed or real subscriber metadata |
| Threat Intelligence Demo List | Demonstrates a local watchlist lookup | No partner network; display hash is not secure anonymization |
| Automated Case Review | Creates and tracks rule-based case summaries | No autonomous AI agent or analyst notification |
| Report a Scam | Stores local, unverified reports | No backend moderation or shared community queue |
| Rules Lab | Tests thresholds against local demonstration records | Rule condition text is descriptive, not executable; no ground-truth dataset |

## Supabase status

A separate Supabase project named **FraudX** exists. Its database contains these five tables:

- `fraud_events`
- `scam_reports`
- `investigations`
- `fraud_rules`
- `blacklist_entries`

RLS is enabled on every table. The current policies restrict each authenticated user to rows owned by that user. The policy set was verified directly in PostgreSQL.

**Important:** the website frontend is not yet connected to this Supabase project. The current application still uses browser `localStorage`. There is no login/signup interface, no session-aware data layer, and no live read/write path from the pages to these tables. The tables currently contain no records.

The current report and blacklist policies are private to each user; they do not create a shared public community-report or consortium service. Shared moderation and threat intelligence would need a deliberately designed server-side workflow and stricter abuse controls.

## What the website should contain before a real pilot

1. **Authentication and roles:** secure sign-in, account recovery, analyst/admin roles, and role-based access control.
2. **A connected data layer:** session-aware Supabase reads/writes with RLS; remove sensitive subscriber data from browser-only storage.
3. **A clearly labeled analyzer:** input validation, evidence, explainable signals, uncertainty, and a human-review recommendation.
4. **A real dashboard:** time filters, source labels, export controls, accurate denominators, and only metrics backed by real records.
5. **Authorized data ingestion:** a documented, consented operator integration for CDR/SMS metadata; never scrape or fabricate subscriber records.
6. **Investigation management:** case ownership, evidence history, review notes, status transitions, audit trail, and retention controls.
7. **Report moderation:** duplicate/spam protection, rate limits, review states, appeal/correction process, and no automatic penalties from report counts.
8. **A validated rules lab:** labeled test data, reproducible evaluation, precision/recall, false-positive rate, false-negative rate, and versioned rules.
9. **Threat-intelligence controls:** server-side keyed hashing/tokenization, partner agreements, provenance, expiry, revocation, and no raw phone-number sharing by default.
10. **Privacy and security center:** clear data-use notice, data minimization, retention/deletion process, access logs, and incident response.
11. **Operational monitoring:** service health, ingestion failures, model/rule version, latency measurements, and alerting.
12. **Accessibility and performance:** keyboard support, accessible labels, responsive tables, compressed images, and mobile testing.

## Remaining limitations and next steps

- **Not production-ready:** the current scoring thresholds are illustrative and have not been calibrated against a representative, independently labeled Ethiopian telecom dataset.
- **No trained ML model:** language detection and risk classification are heuristic rules. The confidence indicator is not a calibrated model probability.
- **No live telecom integration:** all CDR/IMEI/IMSI data in the stream is synthetic.
- **No actual blocking:** the application only displays recommendations. Real restrictions require an authorized operator integration, human governance, and safeguards against false positives.
- **No frontend Supabase integration yet:** implement authentication and persistence next, then test RLS with separate test accounts.
- **Live browser QA pending:** automated page retrieval returned `login_required` from Vercel, so the latest deployed page could not be inspected in an unauthenticated browser. The deployment build status was READY; visual interaction testing should be completed while signed in.
- **Performance:** the three PNGs are approximately 1.5 MB each. Consider generating optimized WebP/AVIF variants and responsive sizes before broader public use.

## Recommended implementation order

1. Complete Supabase authentication and per-user persistence, then test isolation with two separate accounts.
2. Add a proper labeled evaluation dataset and tune the rule-based classifier before describing any accuracy or detection rate.
3. Add moderated report handling and secure, server-side threat-intelligence workflows.
4. Add authorized operator ingestion only after privacy, legal, and operational review.
5. Run manual browser QA on desktop and mobile, then add automated regression tests and accessibility checks.

**Audit conclusion:** the repository is syntactically consistent and several important prototype defects have been corrected. The site is suitable for a clearly labeled demonstration and further development, but it must not be presented or used as a live telecom protection system yet.


---

## Phase 1 remediation update — 12 December 2026

This section supersedes any earlier statements above that conflict with the current Phase 1 branch.

**Implementation branch:** `fraudx-phase1-bugfixes`  
**Review pull request:** [#1 — FraudX Phase 1 fixes](https://github.com/theonlytemesgen/Real-Time-AI-Telecom-Fraud-Interceptor/pull/1)  
**Merge/deployment status:** The changes are on a separate branch and have not been merged into `main` or deployed.

### Fixes made in Phase 1

- Credential-request detection now recognizes the tested English, Amharic, Afaan Oromo, and Tigrinya PIN-request examples.
- Negation is evaluated within its sentence, so a warning sentence cannot cancel a separate request sentence.
- Latin-script keyword matching uses token boundaries; punctuation such as a colon no longer makes ordinary English text unknown.
- Urgent money requests and account-lockout messages paired with suspicious links receive warning-level heuristic scores.
- The two UI pages now read the engine's `recommended_action` property.
- Automatic `syncToConsortium` calls were removed from simulation and CDR processing. Manual user-triggered additions on the demo-list page remain.
- Ethiopian local and international mobile-number formats are normalized for report grouping, blacklist matching, and demo-watchlist lookup.
- Existing traffic scores are recalculated through the current engine when a page initializes. Seed records are generated with engine-derived scores.
- Case status is visible after review/resolution actions. Case summaries omit velocity when no velocity metadata exists.
- Rules Lab evaluates a restricted set of supported expressions (keyword, velocity, line type, urgency count, and blacklist match). Unsupported expressions are rejected. Its output is limited to match counts because there is no labeled ground truth.
- Synthetic IMSI, IMEI, and tower fields are explicitly labeled as synthetic demo metadata.
- UI labels now describe block recommendations and heuristic scores rather than claiming that communications were blocked or that scores are probabilities.
- The Report page no longer promises a +25% score boost from unverified reports. Unverified reports are grouped and displayed but do not increase risk scores or automatically blacklist senders.

### Regression tests

The repository now includes `tests/app.test.js`, `package.json`, and a GitHub Actions workflow.

The latest recorded run for the Phase 1 branch executed `npm test` with **27 tests passed and 0 failed**. The suite covers the listed detection regressions, phone-number normalization, report grouping, Rules Lab condition evaluation, case-summary handling, action-property usage, removal of automatic synchronization, dashboard score recalculation, and syntax parsing of inline scripts in all eight HTML pages.

### Current limitations and items not validated in this phase

- The score remains an additive heuristic score from 0 to 100. It is not a calibrated probability and has no measured precision, recall, false-positive rate, Brier score, or reliability curve.
- Amharic, Afaan Oromo, and Tigrinya phrase patterns are provisional and require native-speaker review.
- Community reports remain unverified. A future reviewed/moderated workflow is required before report evidence can influence a sender's score.
- The Supabase tables and RLS claims in the earlier audit were not independently rechecked during Phase 1. The frontend still uses browser `localStorage`; no Supabase login or persistence has been added.
- Browser visual testing, real-device mobile/desktop testing, live deployment verification, and telecom integration testing were not performed in this phase.
- FraudX still cannot intercept, block, or restrict real SMS, calls, phone numbers, or transactions.


---

## Phase 2 remediation update — 12 December 2026

**Implementation branch:** `fraudx-phase1-bugfixes`  
**Pull request:** [#1 — FraudX Phase 1 fixes](https://github.com/theonlytemesgen/Real-Time-AI-Telecom-Fraud-Interceptor/pull/1)  
**Merge/deployment status:** Changes remain on the review branch; they have not been merged into `main` or deployed.

### Phase 2 changes

- Added a centralized, versioned scoring configuration (`SCORING_CONFIG`) for risk thresholds, signal weights, and velocity cutoffs. The values remain provisional and are not statistically calibrated.
- Improved English negation handling so a caution later in a sentence does not cancel an earlier credential request, while a direct negated request such as “Don't send your PIN” is not treated as an active request.
- Added exact evidence-sentence output for supported credential-request patterns, matched terms, review limitations, score components, and a scoring configuration version.
- The analyzer now displays matched evidence and language-related limitations alongside its result.
- JSON analysis output includes evidence sentences and review notes.
- Block decisions are labelled consistently as **BLOCK RECOMMENDED**, not as an executed block. Existing case-history and table labels recognize the recommendation state.

### Phase 2 validation

GitHub Actions run [#29](https://github.com/theonlytemesgen/Real-Time-AI-Telecom-Fraud-Interceptor/actions/runs/48974642894) completed successfully. The regression suite reported **30 tests passed, 0 failed**, including the new negation, evidence/provenance, and scoring-configuration tests. The suite also checks JavaScript syntax in the eight HTML pages.

### Remaining limitations

- The scoring weights and thresholds have not been calibrated against a representative, independently labeled Ethiopian telecom dataset.
- The output is a heuristic score, not a probability or measured fraud likelihood.
- Amharic, Afaan Oromo, and Tigrinya phrase patterns still require review by fluent native speakers. No claim of full multilingual coverage is made.
- Evidence sentences currently cover supported credential-request patterns; they are not a complete natural-language explanation for every possible signal.
- No model training, dataset accuracy evaluation, Supabase connection, live telecom integration, or deployment was performed in Phase 2.


---

## Phase 3 remediation update — 12 December 2026

**Scope:** Synthetic dataset preparation, reproducible evaluation and initial language-rule corrections. No ML model was trained.

### New files and commands

- `data/evaluation-cases.json`: 28 authored synthetic SMS examples, 14 provisionally labelled fraud and 14 benign. The set includes English, Amharic, Afaan Oromo and Tigrinya.
- `scripts/evaluate.js`: reproducible evaluator reporting TP, FP, TN, FN, precision, recall, F1, accuracy and false-positive rate, overall and by intended language group. It also reports language-identification mismatches and case IDs for errors.
- `DATASET_GUIDE.md`: documents the current dataset's provenance, limitations, future benchmark methodology and privacy safeguards.
- `npm run evaluate`: runs the evaluator. GitHub Actions now runs both `npm test` and `npm run evaluate`.

### Findings and targeted corrections

The first run on the 28-example development set found one missed Amharic PIN suffix variant and confusion between Amharic/Tigrinya and between Oromo/English for short examples. The rules were updated to cover the observed Amharic suffix and to use additional provisional Tigrinya/Oromo language markers. Regression tests were added for these cases.

### Latest synthetic development-set result

The latest GitHub Actions run completed successfully. On this exact 28-example synthetic set, at the warning threshold of 35:

- Overall: TP 14, FP 0, TN 14, FN 0.
- Precision 100%, recall 100%, F1 100%, accuracy 100%, false-positive rate 0%.
- Per-language groups: 16 English examples, 4 Amharic, 4 Afaan Oromo, and 4 Tigrinya; each group scored 100% on this set and all 4 language groups matched the expected language labels for these examples.
- Regression tests and the synthetic evaluation command both completed successfully.

**Critical interpretation:** These are not real-world accuracy figures. The dataset is very small, entirely synthetic, manually labelled, and was used to discover and tune rules. It is a development/regression set, not an independent locked test set. A 0% observed false-positive rate here does not imply a 0% real-world false-positive rate. The language examples and labels still require fluent native-speaker review.

### Next requirements before ML or public accuracy claims

- Build a substantially larger, independently reviewed dataset with realistic benign hard negatives and varied fraud patterns.
- Have at least two fluent annotators label each non-English example and adjudicate disagreements.
- Create separate development and locked test sets, preventing near-duplicate campaign/template leakage.
- Report sample counts and uncertainty; mark small language groups as insufficient evidence.
- Do not collect or publish private subscriber messages, phone numbers, OTPs, PINs, passwords, call recordings or identifiable telecom metadata without appropriate consent, safeguards and review.

No Supabase connection, ML training, live telecom integration, blocking, or deployment was performed in Phase 3.


---

## Phase 4 remediation update — 12 December 2026

**Scope:** Supabase project inspection, least-privilege access, browser authentication and account-scoped persistence. The changes remain on the draft review branch and have not been merged or deployed.

### Supabase project and schema

- Connected to the existing Supabase project named **FraudX** in the `eu-west-1` region, running PostgreSQL 17.
- Inspected all five existing tables: `fraud_events`, `scam_reports`, `investigations`, `fraud_rules`, and `blacklist_entries`.
- All five tables already had Row Level Security enabled and owner-scoped policies for the `authenticated` role.
- The tables contained zero rows before and after the migration; no user records were migrated, overwritten or deleted.
- Applied migration `20261212124159_fraudx_phase4_cloud_access`.
- Revoked all table privileges from `anon`; granted only the required operations to `authenticated`. The reports table receives SELECT, INSERT and DELETE only.
- Verified with `has_table_privilege`: `anon` cannot SELECT, INSERT or TRUNCATE `fraud_events`; `authenticated` can SELECT and INSERT but cannot TRUNCATE.
- Updated the event verdict constraint to distinguish `BLOCK_RECOMMENDED` from an executed `BLOCKED` verdict, and added a per-user unique index for idempotent event upserts.
- Supabase security issues check returned no warning-or-higher findings after the migration.

### Website integration

- Added `supabase-config.js` with the project URL and browser-safe publishable key. No secret/service key is included in frontend files.
- Added `cloud.js`, loading the pinned Supabase JavaScript SDK v2.120.0 and providing email/password sign-up, sign-in, sign-out, account status and owner-scoped data loading.
- Added account persistence for analyzed events, investigations, reports, custom rules and personal watchlist entries.
- Cloud-loaded records are kept separate from browser-only demo records. Synthetic seed traffic and generated CDR records are not uploaded.
- Raw analyzed SMS/call text is not saved to `fraud_events`. A report's message text is uploaded only when the user selects the explicit optional checkbox; the sender number and category are saved privately when a signed-in user submits a report.
- Signing out removes cloud-loaded records from the local browser cache. Existing browser-only demo data remains local.
- Added `SUPABASE_SETUP.md` with the data model, first-use instructions and privacy behavior.

### Phase 4 validation

GitHub Actions run [#71](https://github.com/theonlytemesgen/Real-Time-AI-Telecom-Fraud-Interceptor/actions/runs/48975717905) completed successfully:
- Regression tests: **41 passed, 0 failed**.
- Synthetic evaluation step completed successfully. Its existing 28-example development-set limitations still apply; its metrics are not production accuracy.
- Cloud-module syntax, publishable-key use, opt-in report-text storage, synthetic-record exclusion and migration safeguards are covered by new tests.
- All eight HTML pages were checked for the Supabase config and cloud module script references.

### Remaining validation and limitations

- The browser authentication flow has not yet been tested end-to-end with a newly created account. Email confirmation and the Supabase Auth Site URL / Redirect URL allow-list must match the actual website origin.
- A real signed-in insert/read/update cycle has not been performed; the database remains empty.
- No browser visual QA, live mobile/desktop QA, Vercel deployment, merge to `main`, live telecom connection, message interception or blocking was performed.
- Reports and all other user data are private to each account under the current owner-scoped RLS policies; this does not create a shared community moderation feed.


---

## Phase 5 hardening update — 12 December 2026

### Completed checks and corrections

- Confirmed the Phase 4 CI merge commit is on `main`; GitHub Actions run #76 completed successfully.
- Re-inspected the five Supabase tables, column definitions, foreign keys, RLS policies, grants and unique indexes. All five tables retain RLS and owner-scoped policies. No user rows were present during the review.
- Supabase security advisor returned no warning-level findings. Performance advisor returned six informational unused-index notices on the empty prototype database; these indexes were retained because their intended query paths are present in the app.
- Corrected the fraud-event unique index from partial to non-partial so PostgreSQL can infer the browser client's `ON CONFLICT (user_id, external_id)` target. Verified the resulting index definition in the live database.
- Added a matching repository migration for reproducible setup.
- Hardened cloud event metadata with an explicit allow-list. Exact evidence sentences, matched terms and free-form trigger details are excluded from cloud storage.
- Added a guard that discards late cloud reads if the signed-in account changes while a request is in flight.
- Changed email confirmation redirects to the site root and documented the exact URL allow-list requirement.
- Improved the account controls' narrow-screen layout and added general mobile layout refinements.
- Added regression tests for event-index inference, metadata privacy, account-switch races and email redirect behavior.

### Assets and browser performance

The repository contains three PNG images of approximately 1.5–1.6 MB each. The source binary assets were not recompressed in this pass; visible images are configured for asynchronous decoding and below-the-fold images use lazy loading. A proper WebP/AVIF conversion remains a separate asset-processing task rather than claiming compression that was not performed.

### Remaining verification

- Automated source tests and the synthetic development-set evaluator are run in GitHub Actions for this branch.
- Live browser sign-up/sign-in and authenticated read/write round-trip remain unverified because they require a real account and the deployed site's final Auth URL configuration.
- Manual visual checks across physical mobile and desktop browsers have not been performed.
- FraudX remains a rule-based demonstration prototype, not a production telecom interception or blocking system.
