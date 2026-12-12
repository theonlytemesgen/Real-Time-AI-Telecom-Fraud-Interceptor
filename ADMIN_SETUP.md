# FraudX Admin Console Setup

The administrator console is available at `/admin.html`. It is protected twice:
- The page checks the signed-in user's trusted Supabase `app_metadata.role` claim before rendering the admin data area.
- Supabase Row Level Security policies independently enforce the same claim on every cross-account query and moderation operation.

## Grant the first administrator

Do this only from the Supabase Dashboard SQL Editor while signed in as the project owner. Replace the email with the exact email address of the account that should be the administrator.

```sql
update auth.users
set raw_app_meta_data =
  coalesce(raw_app_meta_data, '{}'::jsonb) || '{"role":"admin"}'::jsonb
where lower(email) = lower('YOUR_LOGIN_EMAIL');
```

Confirm that exactly one intended account was changed:

```sql
select id, email, raw_app_meta_data ->> 'role' as role
from auth.users
where lower(email) = lower('YOUR_LOGIN_EMAIL');
```

Then sign out of FraudX and sign back in so the refreshed access token contains the new trusted claim. Open `https://fraudx-pi.vercel.app/admin.html`.

## Remove administrator access

From the Supabase Dashboard SQL Editor:

```sql
update auth.users
set raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb) - 'role'
where lower(email) = lower('YOUR_LOGIN_EMAIL');
```

Sign the account out and revoke its active sessions if immediate revocation is required. Existing JWTs can retain old claims until they expire or the session is revoked.

## Security notes

- Never put the role in `user_metadata`; users can edit that field themselves.
- Never expose a Supabase service-role or secret API key in browser code.
- Do not automatically grant admin to new signups.
- Admin report moderation changes only the report status and writes an audit event. Reports remain unverified; a status change is not proof that a sender committed fraud.
- The admin events table deliberately excludes message bodies. Report descriptions are shown only when a submitter explicitly opted to save them.
- This console does not provide Auth user creation/deletion or account suspension. Those privileged user-management operations should be added only through a separately secured server-side endpoint.
