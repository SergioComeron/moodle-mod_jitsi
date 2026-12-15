#!/usr/bin/env bash
# Runs the screenshot feature (tests/behat/screenshots_view.feature, tag @screenshots) in a test Moodle
# and prints where the PNG files were saved.
#
# Usage:
#   MOODLE_DIR=/path/to/test/moodle scripts/screenshot-view.sh [output-folder]
#
# Needs a test Moodle (never a production one) with this plugin installed, Behat initialised
# ("php admin/tool/behat/cli/init.php") and Chrome/chromedriver or Selenium running as for any Behat run.
# The Spanish scenario downloads the "es" language pack, so it needs network access.
#
# Optional variables:
#   BEHAT_CONFIG   Path to behat.yml. Defaults to <behat_dataroot>/behatrun/behat/behat.yml.
#   BEHAT_PROFILE  Behat profile for the browser (default: chrome).
set -euo pipefail

plugin_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out_dir="${1:-$plugin_dir/screenshots}"

if [ -z "${MOODLE_DIR:-}" ] || [ ! -f "$MOODLE_DIR/config.php" ]; then
  echo "Set MOODLE_DIR to the root of a test Moodle (the folder that contains config.php)." >&2
  exit 2
fi

behat_bin="$MOODLE_DIR/vendor/bin/behat"
if [ ! -x "$behat_bin" ]; then
  echo "Missing $behat_bin. Run 'composer install' in $MOODLE_DIR." >&2
  exit 2
fi

if [ -z "${BEHAT_CONFIG:-}" ]; then
  dataroot="$(php -r 'define("CLI_SCRIPT", true); require $argv[1] . "/config.php"; echo $CFG->behat_dataroot ?? "";' "$MOODLE_DIR")"
  if [ -z "$dataroot" ]; then
    echo "behat_dataroot is not set in $MOODLE_DIR/config.php. Configure Behat or set BEHAT_CONFIG." >&2
    exit 2
  fi
  BEHAT_CONFIG="$dataroot/behatrun/behat/behat.yml"
fi
if [ ! -f "$BEHAT_CONFIG" ]; then
  echo "Missing $BEHAT_CONFIG. Run 'php admin/tool/behat/cli/init.php' in $MOODLE_DIR first." >&2
  exit 2
fi

mkdir -p "$out_dir"
rm -f "$out_dir"/view-student-*.png

JITSI_SCREENSHOT_DIR="$out_dir" "$behat_bin" \
  --config "$BEHAT_CONFIG" \
  --profile "${BEHAT_PROFILE:-chrome}" \
  --tags '@mod_jitsi&&@screenshots'

echo
echo "Screenshots saved in: $out_dir"
ls -1 "$out_dir"/view-student-*.png
