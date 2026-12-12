FraudX — Telecom Fraud Detection Prototype

This repository contains the source for a browser-based educational prototype.
Open index.html in a modern browser or deploy the repository with Vercel.

Important limitations:
- The application currently uses browser localStorage for its demo records.
- The traffic feed, CDR records, watchlist, and reports are synthetic/local demonstrations.
- No live Ethio telecom or telebirr network is connected.
- The text classifier is a rule-based heuristic, not a trained machine-learning model.
- The recommended actions do not block or modify real calls, SMS, or transactions.
- Do not enter real subscriber information, phone records, credentials, or private messages.

Main pages:
- index.html — project overview
- simulation.html — test message/call samples
- dashboard.html — local demonstration metrics
- cdr-stream.html — synthetic CDR feed
- report.html — local unverified report form
- investigations.html — rule-based case summaries
- consortium.html — local demo watchlist
- rules-lab.html — threshold experiments

Supabase schema has been created separately, but the frontend is not yet connected to it.

Detailed technical findings and remaining limitations: see AUDIT_REPORT.md.
