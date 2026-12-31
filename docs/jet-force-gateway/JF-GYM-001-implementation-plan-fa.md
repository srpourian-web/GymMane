# JF-GYM-001 — Jet Force / GymMane Integration Plan

**Status:** Server-side SSO core implemented in development branch; Dart integration/regression tests passed in GitHub Actions (run 17); WordPress PHP syntax lint passed (run 18); not a production deployment  
**Target branch:** `jetforce-development`  
**Repository:** `srpourian-web/GymMane`  
**Owner approval:** Build the integration in the development branch only. Do not merge, deploy, or change the live WordPress site without a separate explicit approval.

## 1. Accepted architecture

- `j4c.ir` remains the identity, authentication, membership, and entitlement authority.
- `gym.j4c.ir` hosts the GymMane web application on an independent Docker-capable server.
- GymMane state, history, exercise media, and user training records remain on the GymMane server's persistent data volume.
- GitHub stores source code and release history only.
- The existing shared WordPress host acts as a lightweight access gateway. It must not proxy or store workout state or media.
- Vercel is not a required component.

## 2. Integration boundary

The integration consists of two separately deployable components:

1. A WordPress gateway plugin in this repository under `integrations/wordpress/jet-force-gateway/`. It will:
   - require an authenticated WordPress user;
   - ask the Jet Force membership/entitlement provider whether GymMane access is active;
   - deny access by default if no entitlement provider is connected;
   - create a short-lived signed assertion only after access is confirmed;
   - submit the assertion to GymMane using an HTTPS browser POST, never a query-string token;
   - keep the shared signing secret outside the repository, supplied through a server-side constant.
2. A GymMane server extension. It will:
   - validate the assertion signature, issuer, audience, issue time, expiry, subject, and one-time identifier;
   - reject malformed, expired, wrong-audience, and replayed assertions;
   - derive an opaque, non-PII per-user storage key from the issuer and subject;
   - create or resolve a separate GymMane data space for that identity;
   - issue a short-lived Secure, HttpOnly session cookie;
   - never accept WordPress user-supplied paths or labels as filesystem paths.

## 3. Assertion contract (version 1)

The signed token is a compact HMAC-SHA256 JWT-like assertion.

Required claims:

- `iss`: exact configured Jet Force issuer.
- `aud`: exact configured GymMane audience.
- `sub`: stable opaque WordPress identity, namespaced by site; no email, phone, or display name.
- `iat`: issue time in Unix seconds.
- `exp`: expiry; target maximum lifetime 120 seconds.
- `jti`: cryptographically random one-time identifier.

The verifier must enforce a small clock-skew allowance, a strict maximum token size, constant-time signature comparison, and replay protection. Signing and verification secrets must be identical, high-entropy, environment-provided, and never committed.

## 4. Per-user isolation

- Each Jet Force identity maps to one deterministic opaque GymMane storage directory.
- The directory key is derived using SHA-256 over a domain-separated issuer/subject value; raw WordPress IDs are not used as directory names.
- User A must not be able to read or mutate User B's state, history, or media by changing URL paths, cookies, or API requests.
- Existing manually configured GymMane users and password login must continue to work.
- No user data may be written to WordPress, GitHub, or the shared hosting filesystem.

## 5. Security and operational requirements

- HTTPS is mandatory in production.
- No shared secret, token, password, personal training record, or media file may enter Git.
- Tokens must not appear in URLs, browser history, referrer headers, or application logs.
- Session cookies must be Secure, HttpOnly, scoped to the user's GymMane path, and have a bounded lifetime.
- Access is denied by default when the WordPress entitlement provider is absent or errors.
- Membership revocation behavior and session lifetime must be documented and tested.
- The GymMane server must use a persistent volume for all user data and must not expose its raw application port publicly.
- Preserve the upstream GymMane license and required attribution notices.

## 6. Implementation sequence

### Phase A — Server-side authentication and isolation

**Implemented on `jetforce-development`:**
- HS256 assertion verification with strict issuer/audience, issue/expiry, algorithm, subject, and JTI validation.
- Durable replay cache in the GymMane data directory; server startup fails closed if the cache cannot be read.
- HTTPS-only browser POST exchange at `/auth/jetforce`, exact Origin validation, and no assertion in the URL.
- Opaque deterministic per-user data spaces under `GYMMANE_DATA/jetforce/<opaque-key>`.
- Random server-side sessions with Secure, HttpOnly, SameSite=Lax cookies scoped to each user's path; session lifetime is two hours.
- State, history, media, and optional sync storage are separated by user.
- Existing password and configured multi-person routes are retained.

**Still required before Phase A acceptance:**
- Full Dart test suite passed in GitHub Actions run 17 (commit `ada54c648668d4f363cbd7f991a3ba40ae6fb859`).
- Add regression tests confirming existing password and configured multi-person flows remain unchanged.
- Review reverse-proxy trust for `X-Forwarded-Proto`; only a trusted TLS-terminating proxy may set it.
- Add a production rate-limit / operational alert policy for failed exchanges and storage errors.

### Phase B — WordPress gateway plugin
- Add a minimal plugin with a fail-closed entitlement adapter.
- Add a documented filter/interface for the Jet Force Membership Core entitlement provider.
- Add a launch shortcode/block integration.
- Generate assertions matching the server contract: `iss`, `aud`, opaque `sub`, `iat`, `exp` (maximum 120 seconds), and random `jti`.
- Submit the assertion using a browser POST to `https://gym.j4c.ir/auth/jetforce`.
- Configure the same high-entropy secret in WordPress server configuration and GymMane environment; never expose it in the admin UI or repository.
- Test unauthenticated, non-entitled, provider-error, and entitled flows.

### Phase C — Integration and deployment readiness
- Verify the exact membership entitlement API before connecting the plugin to production membership data.
- Test browser cookie behavior across `j4c.ir` and `gym.j4c.ir`.
- Test logout, expiry, revocation window, account changes, and user-data isolation.
- Prepare Docker and reverse-proxy deployment instructions.
- Do not deploy until the independent server, DNS, TLS, persistent storage, backup, and restore process are confirmed.

## 7. Explicitly out of scope

- No changes to the upstream `main` branch.
- No merge or production deployment.
- No live WordPress plugin installation or activation.
- No purchase of a VPS or change to DNS.
- No storage of workout data in WordPress or GitHub.
- No Vercel dependency.
- No assumption that a WordPress login alone grants a paid GymMane entitlement.

## 8. Server configuration

Set these environment variables only on the independent GymMane server:

- `GYMMANE_JF_SECRET`: high-entropy shared secret, at least 32 characters; never commit it.
- `GYMMANE_JF_ISSUER=https://j4c.ir`.
- `GYMMANE_JF_AUDIENCE=https://gym.j4c.ir`.

All three must be configured together. The exchange endpoint rejects requests unless the trusted reverse proxy reports HTTPS and the browser Origin matches the configured issuer. Assertions are sent as a form field named `assertion` or as JSON `{"assertion":"..."}` in a POST body. Successful exchange returns HTTP 303 and sets a path-scoped session cookie. The session lasts two hours; entitlement revocation therefore takes effect no later than session expiry unless the user logs out.

## 9. Acceptance criteria

The integration is not complete until automated tests demonstrate:

1. A valid, unexpired assertion creates a session for exactly one opaque user space.
2. Invalid signatures, expired tokens, wrong issuer/audience, malformed claims, and replayed identifiers are rejected.
3. Two users receive isolated state and media storage.
4. The session cookie has the required security attributes and bounded lifetime.
5. Existing GymMane login and configured multi-person behavior remain functional.
6. The WordPress gateway denies access by default until the real Jet Force entitlement provider is connected.
7. No secret or user training data is present in the repository.
8. A documented deployment and rollback procedure exists.
9. Existing GymMane password login and configured multi-person behavior pass regression tests.
10. The production reverse proxy is trusted to set `X-Forwarded-Proto`; clients cannot reach the app port directly.

**Current blocker:** the exact Jet Force Membership Core entitlement API and the independent GymMane server/DNS details must be verified before production integration.