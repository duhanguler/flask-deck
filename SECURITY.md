# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.6.x` | Yes |
| `0.5.x` | Security fixes |

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.
Report security concerns privately via GitHub Security Advisories on the `duhanguler/flask-deck` repository.

We aim to acknowledge reports within 48 hours and provide a coordinated fix and disclosure timeline.

## Built-in Security Controls

| Threat Area | Controls in `flask-deck` |
| :--- | :--- |
| Unauthenticated exposure | Fail-closed startup: refuses to mount when `app.debug` is `False` without an explicit `AuthProvider` or `SECRET_KEY` (`SecurityConfigurationError`). Startup `ModelViewChecks` fail fast in production; the demo role switcher is blocked in production. |
| XSS & script injection | Per-request cryptographic nonce CSP (`default-src 'none'; script-src 'self' 'nonce-...'; style-src 'self'; frame-ancestors 'none'`), zero `'unsafe-inline'`, zero `<style>` tags, zero inline `style=`/`on*=` attributes, zero untrusted `innerHTML`, hardened `render_safe_markdown`, validated `#RRGGBB` `/_theme.css`, and allowlisted `template_slots`. |
| Privilege escalation & IAM | Delegated `iam:manage` operators cannot grant wildcard (`**`, `*:*`, `iam:*`) permissions or modify/assign privileged groups. Impersonation is blocked (`403`) on password, session, passkey, and API-key endpoints. Deactivated accounts immediately invalidate Bearer API keys (`401`) and password reset tokens. Last-active-superuser protection prevents lockout. |
| Uploads, media & exports | Magic-byte MIME verification (SVG blocked by default), decompression-bomb pixel guard (`max_image_pixels`), traversal-safe keys, RBAC + `can_view_record` + `scope_query` on `/_media`, `X-Content-Type-Options: nosniff`, `Content-Disposition: attachment`, and CSV/XLSX formula-injection neutralization. |
| Account takeover & SSO | `SecretCipher`-encrypted TOTP 2FA secrets and recovery codes at rest, WebAuthn Passkeys, PKCE `S256` and fail-closed OIDC JWT/JWKS validation (`iss`, `aud`, `nonce`, `alg`, `allowed_domains`), server-side session registry with remote revocation, anti-enumeration Forgot Password (`Referrer-Policy: no-referrer`, `Cache-Control: no-store`), sliding-window login rate limiting (`429 Retry-After`), and `session.clear()` fixation rotation. |
| CSRF, replay & concurrency | Cryptographic per-session CSRF token (`hmac.compare_digest`), `Sec-Fetch-Site`/`Origin` checks on cookie mutations (and Origin-rebinding check on `/_mcp`), `ETag`/`If-Match` optimistic concurrency control (`409 Conflict`), atomic single-claim approval resolution, and `X-Frame-Options: DENY`. |
| Governance, agents & APIs | Declarative four-eyes `approval_required` queue across UI, REST API v1 (`202 Accepted`), and MCP proposals. SHA-256 hashed Bearer API keys (`dk_live_...`) with scoped permissions, CIDR allowlists, tenant propagation, and sliding-window throttling. |
| Mass assignment & tampering | Strict `allowed_form_fields()` allowlist, isolated `VirtualField` dicts, inline child IDOR/`validate_rows()`/`max_rows` checks, uniform `scope_query`/soft-delete/`can_view/edit/delete_record` enforcement across UI, exports, audit revert, REST, and MCP, plus SHA-256 hash-chained audit ledger (`verify_chain()`). |
| SQL console & SSRF | Dialect-aware read-only SQL firewall (blocks write statements, write CTEs, `COPY`, `SET`, `/* /* */` nested comments, PG `$$...$$` / `E'...'`, MySQL `/*!`, and internal `_flask_deck_*` tables), alias-aware `[REDACTED]` secret masking, and unconditional rollback. `WebhookSink` pins validated DNS/IPs and re-validates redirects, blocking loopback, RFC 1918, CGNAT, and cloud metadata (`169.254.169.254`). |
