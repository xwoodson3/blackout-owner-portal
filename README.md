# BLACKOUT Owner Portal

A Flask license-management dashboard for legitimate software distribution. This portal manages subscription keys and one-device activation. It does not interact with Rust, Steam, or Easy Anti-Cheat.

## Features
- Owner-only dashboard
- 24-hour, 7-day, 30-day, and lifetime keys
- Key revocation
- One-device activation and admin rebind
- PostgreSQL persistence for hosted deployments
- CSRF-protected admin forms and login rate limiting

## Render deployment
1. Create a PostgreSQL database (Neon or Render PostgreSQL) and copy its private connection URL.
2. In Render, create a Blueprint from this repository.
3. Set `BLACKOUT_ADMIN_PASSWORD` to a new strong password and `DATABASE_URL` to the database URL.
4. Deploy, then visit the generated Render URL. Username defaults to `Xwoodson3`.
5. Check `/health` for the health response.

Never commit passwords, secret keys, or database URLs. The repository currently may be public; switch it to private in GitHub settings if you do not want the source code public.

## API
POST `/api/license/verify` with JSON `{"key":"BLK-...","machine_id":"app-generated-device-fingerprint"}`.
Use an app-specific privacy-preserving identifier; do not collect raw hardware serial numbers.

This is a starter implementation, not a security-audited commercial licensing service. Back up the database and test recovery before accepting payments.