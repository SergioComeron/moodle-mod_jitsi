@mod @mod_jitsi @javascript @screenshots
Feature: Screenshots of the activity page for pull requests
  In order to show reviewers how the activity page looks
  As a developer
  I need screenshots of the page an enrolled student sees, in English and in Spanish

  Background:
    Given the following "courses" exist:
      | fullname | shortname | category |
      | Course 1 | C1        | 0        |
    And the following "users" exist:
      | username | firstname | lastname | email                |
      | teacher1 | Teacher   | One      | teacher1@example.com |
      | student1 | Student   | One      | student1@example.com |
    And the following "course enrolments" exist:
      | user     | course | role           |
      | teacher1 | C1     | editingteacher |
      | student1 | C1     | student        |
    And the following "activities" exist:
      | activity | name       | intro      | course | idnumber |
      | jitsi    | Open Jitsi | Open intro | C1     | jitsi1   |
    And I change window size to "1280x900"

  Scenario: An open session as seen by a student in English
    When I am on the "Open Jitsi" "jitsi activity" page logged in as student1
    Then "Access" "link" should exist
    And "a[href*='/mod/jitsi/session.php']" "css_element" should exist
    And I should not see "The session has not started"
    And I save a screenshot named "view-student-en"

  Scenario: An open session as seen by a student in Spanish
    Given the "es" language pack is installed
    And the user "student1" uses the "es" language
    When I am on the "Open Jitsi" "jitsi activity" page logged in as student1
    Then "html[lang='es']" "css_element" should exist
    # The strings of the plugin may still be in English, so the link is found by its target and the notice by its style.
    And "a[href*='/mod/jitsi/session.php']" "css_element" should exist
    And "#region-main .alert-info" "css_element" should not exist
    And I should not see "The session has not started"
    And I save a screenshot named "view-student-es"
