# AGENTS.md — mod_jitsi

Moodle activity plugin (`mod_jitsi`, component `mod_jitsi`) that embeds Jitsi Meet. Requires Moodle 4.5+ (see `version.php`).
It is Sergio Comerón's own product (not tied to any institution). Read this file before changing anything.

## Branches and PRs

- Work on a branch off `dev` (`feature/…`, `fix/…`, `chore/…`) and open the PR **against `dev`**.
- `master` is only for releases, decided by Sergio. Never push or open PRs to `master`, never tag.
- Commit messages in English, short, imperative. No `Co-authored-by` lines and no mention of tools or bots.
- Every PR must fill `.github/pull_request_template.md`: **Prueba visible**, **Pruebas**, **Riesgo**, **Cómo revertir**. At most three review rounds.
- CI (`.github/workflows/ci.yml`) must be green: vendor sync, PHP lint, phpcs (moodle-cs), plugin checks, PHPUnit, Behat.

## Layout

- `classes/` (namespaced code, `classes/external` web services, `classes/task` scheduled/ad-hoc tasks), `db/` (install.xml, upgrade.php, access.php, services.php), `lang/`, `templates/`, `amd/src` → `amd/build`.
- `tests/` PHPUnit (`*_test.php`) and `tests/behat/*.feature`; `tests/generator` has the Behat/PHPUnit generators.
- `api/` is a separate small PHP app with its own `composer.json`; **`api/vendor` is committed** and must stay in sync with `api/composer.lock` (CI checks it).
- Root `vendor/` (dev tools: moodle-cs) is git-ignored. Third-party code (`vendor/`, `api/vendor/`, `thirdpartylibs.xml`) is not ours: don't edit it by hand.

## Install in a test Moodle

1. Clone Moodle at a supported branch (`MOODLE_405_STABLE`, `MOODLE_501_STABLE`, `MOODLE_502_STABLE`, `MOODLE_503_STABLE`) with a throwaway database (PostgreSQL or MySQL) and its own `moodledata`.
2. Link or copy this repo into the plugin folder: `<moodle>/public/mod/jitsi` (Moodle 5.1+) or `<moodle>/mod/jitsi` (4.5).
3. `php admin/cli/install.php` (or open the site) and run `php admin/cli/upgrade.php --non-interactive`.
4. For tests add to `config.php`: `$CFG->phpunit_prefix`, `$CFG->phpunit_dataroot` and, for Behat, `$CFG->behat_prefix`, `$CFG->behat_dataroot`, `$CFG->behat_wwwroot`.
5. Do not use a production Moodle as test Moodle.

## Run checks locally

- Lint (from the plugin root): `composer install`, then
  `vendor/bin/phpcs --standard=moodle --extensions=php --ignore=api/vendor,vendor --warning-severity=0 .`
  (`vendor/bin/phpcbf` fixes what it can). Syntax: `find . -name '*.php' -not -path './vendor/*' -not -path './api/vendor/*' -exec php -l {} \;`
- PHPUnit (in the Moodle root): `php admin/tool/phpunit/cli/init.php`, then `vendor/bin/phpunit --testsuite mod_jitsi_testsuite`
  (or a single file: `vendor/bin/phpunit public/mod/jitsi/tests/lib_test.php`). `init.php` may rewrite the root `phpunit.xml`: do not commit that change.
- Behat (in the Moodle root): `php admin/tool/behat/cli/init.php`, start Selenium/Chrome as for any Moodle Behat run, then
  `vendor/bin/behat --config <behat_dataroot>/behatrun/behat/behat.yml --tags @mod_jitsi`.
- Everything CI runs, in one go: `moodle-plugin-ci` (validate, savepoints, mustache, phpdoc, grunt, phpunit, behat).
- Do not add `phpcs:disable` / `phpcs:ignore` to silence a check. Fix the code. If an exception is really unavoidable, scope it to one line or sniff and write why next to it.

## Proof for every PR (Prueba visible)

Decide before coding what evidence convinces, and attach it to the PR. Passing tests alone is not enough.
- UI change: screenshots in the test Moodle, before and after (English and Spanish if texts change).
- Screenshot of the activity page (student view, English and Spanish): `MOODLE_DIR=<test moodle> scripts/screenshot-view.sh [folder]` runs
  `tests/behat/screenshots_view.feature` (tag `@screenshots`) with Behat and Chrome and prints where the PNGs are (default `./screenshots`).
  The Spanish scenario downloads the `es` language pack. CI saves the same PNGs as the artifact `screenshots-<moodle branch>` of the Behat job:
  link it in **Prueba visible**. To add a screen, copy that feature and use the step `I save a screenshot named "<name>"`.
- Logic, web services, tasks: PHPUnit or Behat output (the summary lines are enough) for the new or changed tests.
- Style/CI changes: the phpcs result and the CI run link.

## Project docs

- [docs/PRODUCT.md](docs/PRODUCT.md): what the plugin is, server modes, portal, principles and non-goals.
- [docs/DESIGN.md](docs/DESIGN.md): UI/UX, Mustache/AMD, architecture and plugin vs portal.
- [docs/SECURITY.md](docs/SECURITY.md): threat model, what to protect and what not to block.
- [docs/VERIFY.md](docs/VERIFY.md): fixed verification procedure and pre-merge checklist.

## Do not touch

- No releases, tags, version bumps, Moodle plugins directory uploads or moodle.org publishing. Sergio decides those.
- No UDIMA servers or Moodle sites of any institution, and no production server of the author.
- No secrets: never print, commit or paste tokens, `config.php`, API keys, service-account files or passkeys.
- No repo settings or branch protection changes, no force pushes to shared branches.
- Changes that touch login, MFA, personal data, CI or publishing need Sergio's explicit OK before merging.
