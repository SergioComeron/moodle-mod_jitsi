# Security model — mod_jitsi

Threat model to decide what really needs protection, so reviews block real risks and not harmless changes.
Vulnerabilities are reported privately via GitHub Security (see README, "Support and security").

## What really matters

1. **Guest and invitation access.** `universal.php` is open to guests by design: the invitation token (`t`) is the
   only proof a guest received the link. Tokens must be unguessable, bound to one activity, and never leak through
   logs, URLs of other pages or error messages. History: GHSA fixed in 5.5.1 (guest token bypass).
2. **Presence tokens.** `classes/local/presence_token.php` issues signed tokens for presence web services, including
   guests. Keep signature checks, expiry and activity binding intact. History: GHSA fixed in 5.5.2 (unauthorised presence).
3. **JWT signing and secrets.** JWT for self-hosted/GCP servers, JaaS keys, Google service-account JSON, YouTube and
   Dropbox OAuth tokens. Secrets live in Moodle config or stored accounts, never in the repo, logs, PR text or
   screenshots. Only Moodle may issue valid JWTs for managed servers.
4. **Capability checks and CSRF.** Every page and web service must call `require_login` / `require_capability`
   (capabilities in `db/access.php`, e.g. `mod/jitsi:moderation`, `mod/jitsi:record`, `mod/jitsi:deleterecord`) and
   state-changing requests must check `sesskey`. Shared session checks are in `classes/local/external_access.php`.
   Guest pages are the explicit exception and must validate the invitation instead.
5. **XSS / output escaping.** Escape output (`s()`, `format_string`, Mustache escaping); guest names and recording
   titles are user input. Never pass unescaped data to JS.
6. **Privacy / GDPR.** `classes/privacy/provider.php` declares stored and external data (Jitsi server, Vertex AI,
   portal). New tables or external calls that hold personal data must be added there, with export and delete support.
   AI features send recordings (image and voice) to Vertex AI; they stay opt-in by the admin.
7. **Sensitive areas need Sergio's explicit OK before merging:** login, MFA, personal data, CI and publishing.

Regression tests for these areas: `tests/security_test.php`, `tests/presence_access_test.php`,
`tests/admin_pages_access_test.php`, `tests/privacy/provider_test.php`.

## What does not justify blocking

- Non-sensitive UI copy, labels, translations and layout tweaks.
- Test fixtures and generators with fake users, fake tokens or example data.
- Public room display names and guest display names shown inside the session (they are meant to be visible).
- Documentation, comments, changelog text.
- Dependency bumps of dev tools, as long as CI is green.

When in doubt whether something is sensitive, say so in the PR under **Riesgo** and let the reviewer decide; do not
silently add workarounds.
