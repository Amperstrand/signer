Feature: Inspect the signer
  As an operator, I want to ask the signer what it holds and what state it is
  in, so that I can check a setup before trusting it with anything.

  Scenario: Ask which keys the device holds and what it is doing
    When I run "signer-cli keys --json"
    Then it succeeds
    And the JSON has:
      | keys[0].key_id     | 1                           |
      | keys[0].label      | ca-root                     |
      | keys[0].algorithm  | EC P-256 (secp256r1)        |
      | keys[1].key_id     | 2                           |
      | keys[1].label      | nostr-software              |
      | keys[1].algorithm  | secp256k1 (BIP340 Schnorr / Nostr) |
    And the JSON lists 2 keys
    When I run "signer-cli status --json"
    Then it succeeds
    And the JSON has:
      | card_sw           | 0x9000 |
      | console.event     | state  |
      | console.data.screen | idle |
