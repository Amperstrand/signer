Feature: Sign a digest
  As an operator with data that is hashed somewhere else, I want the signer's
  key to sign that digest so that one key can serve anything. The device is
  honest about what this is: it has not seen the content, and it says so.

  Background:
    Given a message "release image, hashed by the pipeline"

  Scenario: Sign a SHA-256 digest
    When I run "signer-cli digest --hash <digest> --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    And the device showed the review:
      | Operation    | Sign a 32-byte digest (digest approval)                 |
      | Digest (hex) | /^[0-9a-f]{64}$/                                        |
      | Coverage     | DIGEST ONLY - the terminal has NOT seen any content     |
    And the JSON has:
      | signature     | /^[0-9a-f]{128}$/ |
      | signature_len | 64                |
      | verified      | true              |
    And the digest signature verifies with OpenSSL
    And the device audit log shows 1 approved signing operation

  Scenario: Only a 32-byte digest is accepted
    When I run "signer-cli digest --hash 0011 --json --evidence-dir <tmp>/evidence"
    Then it fails
    And stderr contains "digest must be 32 bytes"
    And nothing was signed
