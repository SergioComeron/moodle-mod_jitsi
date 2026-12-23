# Verify — mod_jitsi

Fixed end-to-end verification for every PR. CI (`.github/workflows/ci.yml`) is the reference; local runs catch
problems earlier. Never test on a production Moodle.

## 1. Local setup (Mac mini M6)

- Main checkout: `~/moodles/plugins/mod_jitsi` on `dev`. It may hold local uncommitted changes (e.g. `phpunit.xml`):
  do not revert or commit them. For isolated work use a temporary git worktree under `~/moodles/tmp/`.
- Test Moodles `~/moodles/stable_50X/moodle` hold the plugin as real directories (git worktrees on `local/<moodle>`).
  `~/moodles/bin/jitsi-sync.sh [stable_502 …]` copies the main checkout's working tree into them; it commits nothing.
  It copies from the main checkout, so changes made in another worktree must be tested in CI or synced deliberately.

## 2. Lint and style

```bash
composer install
vendor/bin/phpcs --standard=moodle --extensions=php --ignore=api/vendor,vendor --warning-severity=0 .
find . -name '*.php' -not -path './vendor/*' -not -path './api/vendor/*' -exec php -l {} \;
```

- Mustache lint and Grunt (amd/build up to date, ESLint with 0 warnings) run in the "Plugin checks" jobs.
- If `api/composer.lock` changes: `cd api && composer install` and commit `api/vendor` (CI job
  "api/vendor in sync with composer.lock").
- No `phpcs:disable` / `phpcs:ignore` (or PHPStan ignore, if PHPStan is added) without a reason and an expiry date
  written next to it. Prefer fixing the code. A failure that repeats in review becomes a lint or CI check.

## 3. PHPUnit

In the Moodle root (`~/moodles/stable_502/moodle` or `stable_503`):

```bash
/opt/homebrew/opt/php@8.3/bin/php admin/tool/phpunit/cli/init.php   # only if needed
vendor/bin/phpunit --testsuite mod_jitsi_testsuite
```

CI runs PHPUnit on 4.5, 5.1, 5.2 and 5.3, each with PostgreSQL and MySQL.

## 4. Behat (502 and 503)

```bash
~/moodles/bin/behat-up.sh 502 start
~/moodles/bin/behat-up.sh 502 run --tags @mod_jitsi
~/moodles/bin/behat-up.sh 502 stop
```

Use `503` for Moodle 5.3. `init` re-initialises Behat after plugin changes. Details: `~/moodles/bin/README-behat.md`.

## 5. Visual verification (UI changes)

```bash
~/moodles/bin/behat-up.sh 502 start
cd ~/moodles/stable_502/moodle/public/mod/jitsi
MOODLE_DIR=~/moodles/stable_502/moodle scripts/screenshot-view.sh ~/moodles/screenshots-jitsi/502
```

Produces `view-student-en.png` and `view-student-es.png` (student view of the activity page). CI uploads the same
PNGs as artifact `screenshots-<moodle branch>`. Attach before/after images in **Prueba visible**.

## 6. Before asking for merge

1. PR targets `dev`, fills **Prueba visible**, **Pruebas**, **Riesgo**, **Cómo revertir**.
2. Cold review of the final commit by someone who did not write it: findings ordered by severity, fixed or answered.
3. Stewarding: resolve comments and fix failures until all **16 required checks** are green
   (vendor sync, Moodle Code Style, Plugin checks on 4.5 and 5.2, PHPUnit × 8, Behat × 4).
4. Wait for Sergio's explicit OK. Never merge without it; never merge to `master`, tag or release.
5. Note CI wall-clock time when it changes noticeably; optimisations need a numeric target measured before and after.
