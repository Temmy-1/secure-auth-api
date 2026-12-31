# Security Findings — secure-auth-api

## Days 2-4: Register & Login

### Finding 1: Username enumeration via registration (Accepted risk)
- **Severity:** Low
- **OWASP:** A07 Identification and Authentication Failures
- **Location:** `src/routes/auth.js`, `POST /auth/register`
- **Description:** Registering an existing username returns "Username already taken", which reveals that the account exists.
- **Decision:** Accepted for usability (standard practice). Login does NOT leak this: it uses one generic message and a dummy hash check so response times are equal.
- **Planned mitigation:** Rate limiting (Day 5).

### Control verified: Passwords stored as Argon2id hashes
- **Test:** Inspected the `users` table after registering test accounts.
- **Result:** Every `password_hash` starts with `$argon2id$`. No plain-text passwords are stored.

![Argon2id hashes in the database](screenshots/db-argon2id-hashes.png)

### Control verified: Role cannot be set by the client
- **Test:** Registered `mallory` with `{"role":"admin"}` in the request.
- **Result:** Login returned `"role":"user"`. The attempt to become admin failed (mass assignment blocked, OWASP A01).

### Control verified: Safe error handling
- **Test:** Sent broken JSON to `/auth/login`.
- **Result:** `400 Invalid JSON.` with no stack trace or file paths. Helmet security headers present (e.g. `X-Content-Type-Options: nosniff`).