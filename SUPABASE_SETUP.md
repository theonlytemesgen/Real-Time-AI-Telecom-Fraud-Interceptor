# FraudX Supabase integration

## Connected project
- Project: FraudX
- Region: eu-west-1
- Database: PostgreSQL 17
- Browser client: Supabase JavaScript SDK 2.120.0
- Authentication: Supabase email/password authentication

## Data model
- `fraud_events`: per-account analysis metadata and heuristic scores.
- `scam_reports`: reports submitted by the signed-in account.
- `investigations`: per-account investigation cases.
- `fraud_rules`: per-account saved rule configurations.
- `blacklist_entries`: per-account personal watchlist entries.

All tables use Row Level Security and owner-scoped policies. Anonymous table privileges have been revoked. The browser receives only the publishable API key; never add a secret/service key to browser code.

## Privacy behavior
- Synthetic dashboard and CDR demo records remain local and are not uploaded.
- Analyzed SMS/call message bodies, exact evidence sentences, matched terms and free-form trigger details are not stored in `fraud_events`. Only allow-listed derived metadata (language, context label, trigger count, signal names and weights) is retained.
- Scam report numbers and categories are stored privately for the signed-in account. Report text is uploaded only when the optional consent checkbox is selected.
- Signing out removes cloud-loaded records from the browser cache; browser-only demo records remain.
- No records are shared with other users. The current RLS policies do not implement a public moderation or consortium feed.

## First use
1. Open the website and choose **Sign in** in the navigation bar.
2. Create an account using an email address you control and a password of at least 8 characters.
3. If email confirmation is enabled in Supabase Auth, confirm the link sent to your inbox.
4. Sign in. Your saved account records will load on each page.
5. To deploy later, keep this public configuration in the site bundle. Never add a secret key to Vercel client-side variables or frontend files.

## Migration
The database migrations are mirrored in `supabase/migrations/20261212124159_fraudx_phase4_cloud_access.sql` and `supabase/migrations/20261212125152_fraudx_event_upsert_index.sql`.

## Authentication URL configuration

Before testing sign-up on the deployed site, open Supabase **Authentication → URL Configuration**:
- Set the Site URL to the actual deployed FraudX origin.
- Add the exact site-root URL (including the trailing `/`) to the Redirect URLs allow-list. If you use preview domains, add only the specific preview URLs you intend to test.
- The app requests an email confirmation redirect to the site root (`https://your-deployed-origin/`). If email confirmation is enabled, users must follow the confirmation link before signing in.

The repository currently records `https://fraudx-pi.vercel.app` as its homepage, but verify the actual active Vercel domain before setting the Site URL. No deployment or Auth URL setting was changed during Phase 5.


## Phase 5 hardening notes

- Event upserts use a non-partial unique index on `(user_id, external_id)`, which is inferable by PostgreSQL for the client's `onConflict` target. Multiple NULL external IDs remain permitted.
- Cloud event analysis is built from an explicit allow-list; exact evidence sentences, matched terms and free-form trigger details are excluded.
- A late cloud read is discarded if the signed-in account changes before it completes.
- The Supabase security advisor returned no findings at the Phase 5 review. The performance advisor reported six unused-index informational notices on this currently empty prototype database; no indexes were removed.
- A real sign-up/sign-in and signed-in data round-trip still requires browser verification with an account controlled by the project owner.
