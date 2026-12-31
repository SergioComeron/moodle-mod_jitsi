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

namespace mod_jitsi;

use mod_jitsi\local\vm_callback;
use PHPUnit\Framework\Attributes\CoversClass;

defined('MOODLE_INTERNAL') || die();

/**
 * Tests for the authentication of callbacks sent by provisioned VMs.
 *
 * @package    mod_jitsi
 * @copyright  2026 Sergio Comerón Sánchez-Paniagua <sergiocomeron@icloud.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversClass(vm_callback::class)]
final class vm_callback_test extends \advanced_testcase {
    /**
     * Create a GCP server with the given provisioning token.
     *
     * @param string|null $token Stored provisioning token.
     * @return int Server id.
     */
    private function create_server(?string $token): int {
        global $DB;
        return (int) $DB->insert_record('jitsi_servers', (object) [
            'name' => 'Callback server',
            'type' => 3,
            'domain' => 'meet.example.org',
            'gcpinstancename' => 'callback-test-instance',
            'provisioningstatus' => 'provisioning',
            'provisioningtoken' => $token,
            'timecreated' => time(),
            'timemodified' => time(),
        ]);
    }

    /**
     * Send a Jitsi VM callback and restore the request data afterwards.
     *
     * @param array $params Additional request parameters.
     * @return array [int httpcode, array payload]
     */
    private function call_jitsiready(array $params): array {
        $get = $_GET;
        $post = $_POST;
        try {
            $_POST = [];
            $_GET = $params + ['instance' => 'callback-test-instance', 'phase' => 'installing'];
            return vm_callback::dispatch('jitsiready');
        } finally {
            $_GET = $get;
            $_POST = $post;
        }
    }

    /**
     * The stored provisioning token is accepted and updates the server.
     */
    public function test_valid_token_is_accepted(): void {
        global $DB;
        $this->resetAfterTest();
        $token = '0123456789abcdef0123456789abcdef';
        $id = $this->create_server($token);

        [$code, $payload] = $this->call_jitsiready(['token' => $token]);

        $this->assertSame(200, $code);
        $this->assertSame('ok', $payload['status']);
        $this->assertSame('installing', $DB->get_field('jitsi_servers', 'provisioningstatus', ['id' => $id]));
    }

    /**
     * Wrong and empty tokens are rejected without changing the server.
     */
    public function test_invalid_tokens_are_rejected(): void {
        global $DB;
        $this->resetAfterTest();
        $id = $this->create_server('0123456789abcdef');

        foreach (['', 'wrong', '0123456789abcdee', '0123456789abcde', '0123456789abcdef0'] as $token) {
            [$code, $payload] = $this->call_jitsiready(['token' => $token]);
            $this->assertSame(401, $code);
            $this->assertSame('Invalid token', $payload['message']);
        }
        $this->assertSame('provisioning', $DB->get_field('jitsi_servers', 'provisioningstatus', ['id' => $id]));
    }

    /**
     * A server without a stored token rejects every callback.
     */
    public function test_missing_stored_token_is_rejected(): void {
        global $DB;
        $this->resetAfterTest();
        $id = $this->create_server('');

        foreach (['', null] as $stored) {
            $DB->set_field('jitsi_servers', 'provisioningtoken', $stored, ['id' => $id]);
            foreach (['', 'anything'] as $token) {
                [$code] = $this->call_jitsiready(['token' => $token]);
                $this->assertSame(401, $code);
            }
        }
        $this->assertSame('provisioning', $DB->get_field('jitsi_servers', 'provisioningstatus', ['id' => $id]));
    }

    /**
     * A callback without the token parameter is rejected.
     */
    public function test_missing_token_parameter_is_rejected(): void {
        $this->resetAfterTest();
        $this->create_server('0123456789abcdef');
        $this->expectException(\moodle_exception::class);
        $this->call_jitsiready([]);
    }

    /**
     * The shared token check requires non-empty strings.
     */
    public function test_token_check_requires_non_empty_strings(): void {
        $check = new \ReflectionMethod(vm_callback::class, 'valid_token');

        $this->assertTrue($check->invoke(null, 'secret-token', 'secret-token'));
        $rejected = [
            ['secret-token', 'wrong-token'],
            ['secret-token', ''],
            ['', ''],
            [null, ''],
            [null, null],
            [false, false],
            ['secret-token', null],
            ['secret-token', ['secret-token']],
            [['secret-token'], 'secret-token'],
            ['12345', 12345],
            [12345, '12345'],
            ['0', '0'],
        ];
        foreach ($rejected as $case) {
            $this->assertFalse($check->invoke(null, $case[0], $case[1]));
        }
    }
}
