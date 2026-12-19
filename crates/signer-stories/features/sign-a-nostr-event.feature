Feature: Sign a Nostr event
  As a Nostr user, I want my key to live on the signer so that a compromised
  computer cannot post in my name. It may ask for a signature, but only the
  review on the device's own display, approved by me, produces one.

  The device parses the event itself, computes its id, applies a policy the
  host cannot change, shows the event, and signs with BIP340 Schnorr. The host
  never holds the key and has no way to approve.

  Background:
    Given an unsigned Nostr event saying "Hello from the signer"

  Scenario: Sign a note, then check the result independently
    When I run "signer-cli nostr sign --event <tmp>/event.json --set-pubkey --json --evidence-dir <tmp>/evidence > <tmp>/signed.json"
    Then it succeeds
    And the device showed the review:
      | Kind        | 1                     |
      | Content 1/1 | Hello from the signer |
      | Event ID    | /^[0-9a-f]{64}$/      |
      | Policy      | default               |
    And the JSON has:
      | verified | true                          |
      | npub     | /^npub1[02-9ac-hj-np-z]{58}$/ |
      | note     | /^note1[02-9ac-hj-np-z]{58}$/ |
    And the event id is the SHA-256 of the serialized event
    And the BIP340 signature verifies with libsecp256k1
    And the npub and note encode the pubkey and id
    And nak, when installed, verifies the event
    When I run "signer-cli nostr verify --event <tmp>/signed.json --json"
    Then it succeeds
    And the JSON has:
      | verified | true |
    And the device audit log shows 1 approved signing operation

  Scenario: An event that names another key is turned away before anything is signed
    The device signs only with its own key. Without `--set-pubkey` the event
    still names the placeholder key.

    When I run "signer-cli nostr sign --event <tmp>/event.json --json --evidence-dir <tmp>/evidence"
    Then it fails
    And stderr contains "does not match device key"
    And nothing was signed

  Scenario: The device policy refuses an event kind it does not allow
    Given an unsigned Nostr event of kind 4
    When I run "signer-cli nostr sign --event <tmp>/event.json --set-pubkey --json --evidence-dir <tmp>/evidence"
    Then it fails
    And the device refused with status word "0x6985"
    And nothing was signed

  Scenario: The device policy refuses an event with a stale timestamp
    Given an unsigned Nostr event with a timestamp of 1797000000
    When I run "signer-cli nostr sign --event <tmp>/event.json --set-pubkey --json --evidence-dir <tmp>/evidence"
    Then it fails
    And the device refused with status word "0x6985"
    And nothing was signed
