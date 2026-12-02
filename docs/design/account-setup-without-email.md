# Password setup & recovery for accounts without email or mobile

Status: **Proposal — not implemented. To be revisited.** Last updated 2026-12-02.

Related: per-tenant password policy (README → *Password policy*), shared identity
(`docs/shared-identity-migration.md`, local only).

## 1. Problem

Some users have **neither an email address nor a mobile number** — only a per-tenant
username (a "handle-less", username-only identity; single-tenant by construction). For them:

- There is no channel to send a "set your password" or "forgot password" link.
- authrs never generates a password, so whoever onboards or resets them must invent one.

We want onboarding and recovery for these users to be safe, without giving the admin a
working password for someone else's account.

## 2. How passwords are set today

| Path | Behaviour |
|---|---|
| Self signup `POST /signup` | User chooses the password; checked against the tenant policy. Requires an email. |
| Admin create `POST /admin/users` | `password` optional. If given, checked against the policy. If omitted, the account has **no password** and no setup email is sent. |
| Admin reset `POST /admin/users/{id}/reset-password` | Admin must send `newPassword` (policy-checked). `forcePasswordChange: true` makes the user replace it at next login. For identities in more than one tenant, only the force-change flag is applied. |
| Forgot password `POST /forgot-password` → `/reset-password` | Emailed one-time link; the user picks the password. Works for password-less accounts that have an email. Tokens live in `password_reset_tokens` (keyed by `identity_id`, 60-minute TTL). |
| Seed admin (`seed` binary) | Uses `SEED_ADMIN_PASSWORD` as given — **bypasses the password policy**. |

**What works today for username-only users:** admin reset with `forcePasswordChange: true`.
Weakness: the admin invents a real, working password and hands it over (chat, paper, verbally);
until the user changes it, anyone who saw it can log in.

## 3. Options considered

| Option | Summary | Verdict |
|---|---|---|
| A. Server-generated temporary password | If the admin omits the password, authrs generates one that satisfies the tenant policy, forces a change at next login, and returns it once. | Easy, but a working credential still passes through the admin and whatever channel they use. Acceptable fallback only. |
| B. Emailed "set your password" link | Admin create/reset sends a one-time link (reuses the forgot-password token flow). | **Best for users with email**, but does not help this group. |
| C. One-time setup code handed over by the admin | Admin generates a code that can **only set a password**, never log in. The user enters it with their username and chooses their own password. | **Recommended for users without email/mobile.** |
| D. Security questions | — | Rejected: guessable, reused, poor recovery. |

## 4. Recommendation

1. **Setup codes (option C)** as the primary path for onboarding and admin-assisted reset of
   accounts without email/mobile.
2. **Emailed setup link (option B)** for accounts that do have an email — same backend token,
   different delivery.
3. **Recovery codes** (section 6) so these users can reset without an admin.
4. Encourage **TOTP MFA** for these accounts — it needs no email/phone, and the password is
   otherwise their only factor.
5. Optionally keep **option A** as an explicit admin choice (e.g. for kiosk accounts), always
   with forced change.

## 5. Setup codes — proposed design

### Flow

```
Admin:  POST /admin/users/{id}/setup-code
        → 200 { "code": "K7QM-4XPD-R2NV", "expiresAt": "<now + 24h>" }

        Admin hands the code to the user (in person, chat, print, QR on a device).

User:   App "Set password" page
        POST /setup-password
        X-Tenant-ID: acme
        { "username": "ravi.k", "code": "K7QM-4XPD-R2NV",
          "newPassword": "...", "retypePassword": "..." }
        → 200 login result (sessionToken, or mfaRequired)
        → 400 with `violations` if the password fails the tenant policy
        → 401 generic "Invalid username or code" for any code/username mismatch
```

- `POST /admin/users` (no password, no email/mobile) could return a `setupCode` in its
  response automatically, so onboarding is one call.
- Generating a new code cancels any outstanding code for that identity.
- For users with an email, the same endpoint can take `{ "delivery": "email" }` and send a
  link instead of returning the code (option B).

### Properties

- **Not a credential:** cannot be used to log in — only exchanged once for a password.
- **Single-use and short-lived:** default 24h, configurable per tenant (e.g. in the password
  policy or a new `account_setup` kv_store group).
- **User chooses the password** under the tenant's policy; the admin never knows it.
- **Same flow for onboarding and reset.**

### Security requirements (codes are shorter than emailed tokens)

- Bound to the username: a code is only valid together with the matching username in that tenant.
- ~5 wrong attempts invalidates the code; failures also count toward the identity's existing
  lockout (`failed_attempts` / `locked_until`).
- At least 12 characters from an unambiguous alphabet (no `0/O`, `1/I/L`), grouped for reading.
- **Store a hash of the code**, not the code itself (current reset tokens are stored in plain
  text; long random tokens make that tolerable, short codes do not).
- Generic error responses (do not reveal whether the username exists).
- Audit: record who generated each code and when it was redeemed.

### Data model sketch

Reuse `password_reset_tokens` (already keyed by `identity_id`) rather than a new table:

```sql
ALTER TABLE password_reset_tokens
    ADD COLUMN purpose        TEXT NOT NULL DEFAULT 'reset',   -- 'reset' | 'setup_code'
    ADD COLUMN token_hash     TEXT,                            -- setup codes: hash only
    ADD COLUMN attempt_count  INT  NOT NULL DEFAULT 0,
    ADD COLUMN created_by     UUID;                            -- admin membership id
```

(Alternatively a dedicated `setup_codes` table if mixing purposes gets awkward.)

## 6. Self-service recovery without email/mobile

- **Recovery codes:** when the user first sets a password, show ~8 one-time codes to write
  down. Any one, with the username, allows a password reset. The MFA backup-code mechanism
  (`src/services/mfa.rs`, generate + hash + single-use verify) can be reused.
- **TOTP MFA** already works without email/phone.
- If the user loses both password and recovery codes, recovery falls back to an admin setup code.

## 7. Open questions

- Default setup-code TTL (24h?) and whether it is per tenant.
- Should admin create *require* either an email or a setup code for password-less users, so
  accounts are never left unusable?
- Show the code as a QR / deep link for device-based onboarding?
- Should the `seed` binary validate `SEED_ADMIN_PASSWORD` against the default policy?
- Should recovery codes be mandatory for username-only accounts?

## 8. Suggested implementation order

1. Migration + setup-code generation/redemption endpoints, with attempt limits and hashing.
2. Auto-return a setup code from admin create for password-less, handle-less users.
3. Email delivery option for users with an email (option B).
4. Recovery codes.
5. OpenAPI, Postman, README, Rust SDK (`authrs-client`).
