<?php
// This file is part of Moodle - http://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <http://www.gnu.org/licenses/>.

// NOTE: no MOODLE_INTERNAL test here, this file may be required by behat before including /config.php.

// Locate behat_base.php without depending on the plugin's physical path. When the plugin is a symlink
// (for example mod/jitsi -> another checkout) __DIR__ is the real path of the target, so the usual relative
// path '../../../../lib/behat/behat_base.php' does not reach Moodle core.
// $CFG->dirroot cannot be used on its own: when Behat runs the tests it loads the context classes before
// config.php, so $CFG is not set yet. Use it when available, then the relative path, and finally look for
// Moodle core from the files that loaded this one (Behat's context resolver lives inside the Moodle tree).
global $CFG;
$behatbase = null;
if (isset($CFG->dirroot) && is_readable($CFG->dirroot . '/lib/behat/behat_base.php')) {
    $behatbase = $CFG->dirroot . '/lib/behat/behat_base.php';
} else if (is_readable(__DIR__ . '/../../../../lib/behat/behat_base.php')) {
    $behatbase = __DIR__ . '/../../../../lib/behat/behat_base.php';
} else {
    foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS) as $frame) {
        if (empty($frame['file'])) {
            continue;
        }
        $dir = dirname($frame['file']);
        for ($i = 0; $i < 12 && $behatbase === null; $i++) {
            // Moodle 4.5 keeps core in lib/, Moodle 5.x in public/lib/.
            foreach (['/lib/behat/behat_base.php', '/public/lib/behat/behat_base.php'] as $suffix) {
                if (is_readable($dir . $suffix)) {
                    $behatbase = $dir . $suffix;
                    break;
                }
            }
            if (dirname($dir) === $dir) {
                break;
            }
            $dir = dirname($dir);
        }
        if ($behatbase !== null) {
            break;
        }
    }
}
require_once($behatbase);

/**
 * Behat steps used to take screenshots of mod_jitsi pages as visible proof for pull requests.
 *
 * @package    mod_jitsi
 * @category   test
 * @copyright  2026 Sergio Comerón
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class behat_mod_jitsi extends behat_base {
    /**
     * Installs a language pack in the Behat site. Needs network access to download.moodle.org.
     *
     * @Given /^the "(?P<lang_string>[a-z]{2}(?:_[a-z0-9]+)*)" language pack is installed$/
     * @param string $lang Language code, for example "es".
     */
    public function the_language_pack_is_installed(string $lang): void {
        global $CFG;
        require_once($CFG->libdir . '/componentlib.class.php');

        $controller = new \tool_langimport\controller();
        $controller->install_languagepacks($lang);
        get_string_manager()->reset_caches();
    }

    /**
     * Sets the interface language of a user.
     *
     * @Given /^the user "(?P<username_string>[^"]*)" uses the "(?P<lang_string>[a-z]{2}(?:_[a-z0-9]+)*)" language$/
     * @param string $username Username of an existing user.
     * @param string $lang Language code, which must be installed.
     */
    public function the_user_uses_the_language(string $username, string $lang): void {
        global $DB;

        $user = $DB->get_record('user', ['username' => $username], 'id', MUST_EXIST);
        $DB->set_field('user', 'lang', $lang, ['id' => $user->id]);
    }

    /**
     * Saves a PNG screenshot of the current page.
     *
     * The folder is taken from the JITSI_SCREENSHOT_DIR environment variable and defaults to
     * "mod_jitsi_screenshots" inside the system temporary folder.
     *
     * @Then /^I save a screenshot named "(?P<name_string>[^"]*)"$/
     * @param string $name File name without extension, for example "view-student-en".
     */
    public function i_save_a_screenshot_named(string $name): void {
        $dir = getenv('JITSI_SCREENSHOT_DIR');
        if (empty($dir)) {
            $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'mod_jitsi_screenshots';
        }
        if (!is_dir($dir) && !mkdir($dir, 0777, true) && !is_dir($dir)) {
            throw new \Exception("Cannot create the screenshot folder {$dir}");
        }

        $filename = clean_param($name, PARAM_FILE);
        if ($filename === '' || $filename !== $name) {
            throw new \Exception("Invalid screenshot name '{$name}'");
        }

        $path = $dir . DIRECTORY_SEPARATOR . $filename . '.png';
        $png = $this->getSession()->getScreenshot();
        if (file_put_contents($path, $png) === false) {
            throw new \Exception("Cannot write the screenshot to {$path}");
        }
        mtrace("Screenshot saved: {$path}");
    }
}
