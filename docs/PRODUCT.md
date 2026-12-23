# Product principles — mod_jitsi

## What it is

**mod_jitsi** is a Moodle activity module that embeds Jitsi Meet videoconferencing in a course: scheduled sessions,
private sessions, guest invitations, attendance reports, recordings (GCS/Jibri, YouTube, Dropbox, JaaS) and AI features
for recordings (summary, transcription, quiz via Google Vertex AI).

- **Owner:** Sergio Comerón. It is his own product, not tied to any institution.
- **License:** GNU GPL v3 or later (`LICENSE.md`).
- **Repository:** `github.com/SergioComeron/moodle-mod_jitsi`. User docs: <https://sergiocomeron.com/jitsi/docs/>.
- **Moodle versions:** 4.5 to 5.3 (`$plugin->requires = 2024100700`, `$plugin->supported = [405, 503]` in `version.php`).
  CI tests 4.5, 5.1, 5.2 and 5.3.

## Server modes

| Mode | Use |
|------|-----|
| meet.jit.si (public) | Default, for quick tests only: embed sessions are limited to 5 minutes. |
| JaaS (8x8) | Hosted service, no infrastructure to run. |
| Self-hosted with JWT | The site's own Jitsi server; Moodle issues the tokens and moderation. |
| GCP auto-managed (beta) | The plugin provisions and manages a Jitsi + Jibri server in Google Cloud. |

## The mod_jitsi Account portal

Some reporting features (attendance report, recording view tracking, heatmap, course overview, session usage
statistics) are enabled by registering the site for free at [portal.sergiocomeron.com](https://portal.sergiocomeron.com)
(`portal_register.php`, `portal_action.php`, `classes/local/telemetry.php`). The portal is a separate project with its
own repository and server: plugin changes must not assume portal changes, and vice versa. Telemetry is a weekly
anonymous ping (server type, versions, activity count, enabled features); no user or course data is sent.

## Principles

1. **Works on every supported Moodle.** A change must pass on 4.5 through 5.3, PostgreSQL and MySQL.
2. **Teachers and students first.** Joining a session must be one click from the activity page, for logged-in users
   and for invited guests.
3. **Production needs a real server.** Never present meet.jit.si as a production option.
4. **Moodle-native.** Use core APIs (capabilities, forms, output, web services, Privacy API, tasks) instead of custom
   mechanisms.
5. **Privacy by design.** Personal data stays in Moodle unless a feature the admin enabled sends it elsewhere
   (Jitsi server, YouTube, Dropbox, Vertex AI), and that is declared in `classes/privacy/provider.php`.
6. **Backward compatible upgrades.** `db/upgrade.php` savepoints are kept; existing activities keep working after an upgrade.
7. **Small, reviewable changes.** Everything goes to `dev` through a PR with visible proof; Sergio decides releases.

## Non-goals

- Not a video platform: media, recording engines and SFU behaviour belong to Jitsi.
- No lock-in: registration is for usage insight, not for selling features (see README, "mod_jitsi Account").
- No institution-specific behaviour in the plugin.
- AI session minutes were discarded; do not reintroduce them without Sergio's decision.
