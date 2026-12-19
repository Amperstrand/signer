Feature: Review before signing
  As the person responsible for the key, I want to see on the device itself
  exactly what it is about to sign, so that I can refuse anything that is not
  what I intended. The device interprets the request on its own; it does not
  trust the host's description of it.

  These stories drive the card protocol directly and end every request with a
  refusal. The pictures are the simulator's display, captured during the run.

  Background:
    Given the simulator is running
    And the host has selected the applet and verified the PIN

  Scenario: A certificate request is shown in full before anything is signed
    Given the certificate request from the fixtures
    And the host submits the certificate request for review
    Then the display shows the review:
      | CA (issuer) | Trusted Terminal Test CA         |
      | Subject CN  | router-001.lab.invalid            |
      | SANs (DNS)  | router-001.lab.invalid            |
      | Public key  | EC P-256 (secp256r1)              |
      | Key usage   | digitalSignature                  |
      | Type        | End-entity certificate (CA:FALSE) |
    And I keep a picture of the display
    And I keep a picture of the display
    When I reject on the device
    Then nothing was signed

  Scenario: A Nostr event is shown in full before anything is signed
    Given the host submits the Nostr event for review
    Then the display shows the review:
      | Kind        | 1                            |
      | Tag 1       | t: signer                    |
      | Content 1/1 | Hello from the card protocol |
      | Policy      | default                      |
    And I keep a picture of the display
    And I keep a picture of the display
    When I reject on the device
    Then nothing was signed

  Scenario: A digest is shown for what it is: a digest, not content
    Given a message "release image, hashed by the pipeline"
    And the host submits the digest for review
    Then the display shows the review:
      | Operation    | Sign a 32-byte digest (digest approval)             |
      | Coverage     | DIGEST ONLY - the terminal has NOT seen any content |
    And I keep a picture of the display
    When I reject on the device
    Then nothing was signed
