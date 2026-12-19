Feature: Talk to the card without the first-party client
  As a developer writing my own tooling, I want the card protocol to be small
  and documented so that I can implement it myself, and I want its security
  rules to hold no matter what a host sends.

  Background:
    Given the simulator is running
    And the host has selected the applet and verified the PIN
    And a message "hello"
    And the host submits the digest for review

  Scenario: No signature without approval on the device
    A host may submit and commit, but approval is a local act on the device.

    When the host commits
    Then the card answers "0x6982"
    And nothing was signed

  Scenario: Rejecting on the device ends the request without a signature
    When I reject on the device
    And the host commits
    Then the card answers "0x6985"
    And nothing was signed

  Scenario: Approving on the device releases the signature
    When I approve on the device
    And I keep a picture of the display
    And the host commits
    Then the card answers "0x9000"
    When the host fetches the result
    Then the host received 64 bytes
    And the device audit log shows 1 approved signing operation

  Scenario: There is no instruction a host could use to approve
    When the host sends the instruction "0x54"
    Then the card answers "0x6d00"
    And nothing was signed

  Scenario: Three wrong PINs lock the card
    When the host tries the PIN "wrongpin"
    Then the card answers "0x63c2"
    When the host tries the PIN "wrongpin"
    Then the card answers "0x63c1"
    When the host tries the PIN "wrongpin"
    Then the card answers "0x6983"
    And the audit log holds 2 wrong PIN attempts and 1 lockout

  @needs-python-demo
  Scenario: An independent client written from the documentation works
    The Python demonstration implements the protocol from `docs/apdu.md` on
    its own and exercises fifteen rules against the simulator.

    When I run "python3 <repo>/scripts/trusted/demo_cert_issue.py --out <tmp>/demo"
    Then it succeeds
    And stdout contains "/\"all_passed\": true/"
