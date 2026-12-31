# Jet Force GymMane Gateway

WordPress launch bridge for the GymMane server-side SSO endpoint.

## Status

Development implementation only. It is fail-closed and does not grant access until the Jet Force Membership Core adapter supplies the entitlement filter. Do not install on the live site until the membership adapter and deployment secrets are configured and tested.

## Configuration

Add these constants to the server-side `wp-config.php` on `j4c.ir` (never to Git):

```php
define('JF_GYMMANE_SECRET', 'REPLACE_WITH_A_RANDOM_SECRET_OF_AT_LEAST_32_CHARACTERS');
define('JF_GYMMANE_ISSUER', 'https://j4c.ir');
define('JF_GYMMANE_AUDIENCE', 'https://gym.j4c.ir');
```

Generate a secret on a trusted machine with:

```bash
openssl rand -hex 32
```

Set the exact same secret as `GYMMANE_JF_SECRET` on the independent GymMane server. Also set:

```env
GYMMANE_JF_ISSUER=https://j4c.ir
GYMMANE_JF_AUDIENCE=https://gym.j4c.ir
```

The GymMane server must be behind a trusted TLS reverse proxy. The proxy must set `X-Forwarded-Proto: https` and the raw app port must not be publicly reachable.

## Membership Core integration

The gateway now registers its own adapter for the `jetforce_gymmane_has_access` filter and calls the real Membership Core API:

```php
JFMC_Storage::has_access($user_id, 'gymmane')
```

Before using the gateway, open **Jet Force Membership → تنظیمات** and add an enabled service with these exact values:

- Key: `gymmane`
- Title: `GymMane`
- Group: `specialized` (شش‌ماهه و Pro)
- Enabled: yes
- Price: `0` when access is included in the subscription plans

The adapter denies access if Membership Core is missing, the service is missing/disabled, the group is not `specialized`, or the membership check throws an error. Membership Core remains the sole source of truth; a logged-in WordPress account alone is never enough.

## Use

After the membership adapter is connected, add the shortcode to the desired Jet Force page:

```
[jetforce_gymmane_launch]
```

The plugin creates a 90-second HS256 assertion and submits it in a browser POST body to `https://gym.j4c.ir/auth/jetforce`. The token is never placed in a URL. GymMane validates the assertion and creates a two-hour Secure, HttpOnly, SameSite=Lax session scoped to that user's opaque path.

## Identity and data

The subject is derived with HMAC from the Jet Force issuer, WordPress site ID, and WordPress user ID. The raw WordPress ID, email, phone, name, membership details, and training data are not sent to GymMane. GymMane derives a separate opaque storage key and stores training state/media only on its own persistent volume.

## Security notes

- The signing secret is server-side only and must not be committed.
- The plugin intentionally has no settings page for the secret.
- The GymMane endpoint enforces HTTPS and exact browser Origin.
- The GymMane API enforces the configured GymMane Origin on state/media/sync writes. The WordPress launch form is protected by a WordPress nonce and entitlement is rechecked at launch time.
- Sessions last two hours; entitlement revocation is therefore reflected no later than session expiry unless the user logs out.
- The plugin must not be activated before the Membership Core entitlement adapter is implemented and tested.
