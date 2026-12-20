Feature: Verify the audit log
  As an auditor, I want to check that a device's audit log is whole, so that
  I can tell whether a record was changed, removed or reordered after the
  device wrote it. Each record carries the tag of the record before it, and
  `signer-cli audit verify` checks the chain from the lines alone, with no
  device.

  What the chain cannot see is shown with the rest. A log cut short at its
  end, or one rewritten from its first line, verifies, to another head tag.
  The head tag is what an auditor keeps when a log is taken, and holds the
  next one to.

  Background:
    Given a message "release image, hashed by the pipeline"

  Scenario: A log the device wrote verifies
    When I run "signer-cli digest --hash <digest> --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    And the device audit log shows 1 approved signing operation
    When I run "signer-cli audit verify <tmp>/evidence/audit.jsonl"
    Then it succeeds
    And stdout contains "audit chain OK (6 records)"
    And stdout contains "/head tag: [0-9a-f]{64}/"
    And I note the head tag
    When I run "signer-cli audit verify --json <tmp>/evidence/audit.jsonl"
    Then it succeeds
    And the JSON has:
      | verified | true |
      | records  | 6    |
    And the head tag is the one noted

  Scenario: A record changed after the device wrote it is found
    When I run "signer-cli digest --hash <digest> --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    When I change the decision of record 4 in "<tmp>/evidence/audit.jsonl" to "overruled"
    And I run "signer-cli audit verify <tmp>/evidence/audit.jsonl"
    Then it fails
    And stderr contains "audit.jsonl: line 5 of 6 does not follow from line 4: a record was changed, removed or reordered there or before it"

  Scenario: A record removed is found
    When I run "signer-cli digest --hash <digest> --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    When I remove record 4 from "<tmp>/evidence/audit.jsonl"
    And I run "signer-cli audit verify <tmp>/evidence/audit.jsonl"
    Then it fails
    And stderr contains "audit.jsonl: line 4 of 5 does not follow from line 3: a record was changed, removed or reordered there or before it"

  Scenario: The first record gone, the order changed, or a line that is not a record
    When I run "signer-cli digest --hash <digest> --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    When I copy the log "<tmp>/evidence/audit.jsonl" to "<tmp>/nofirst.jsonl"
    And I cut the first record off "<tmp>/nofirst.jsonl"
    And I run "signer-cli audit verify <tmp>/nofirst.jsonl"
    Then it fails
    And stderr contains "nofirst.jsonl: line 1 of 5 does not start the chain: the first record must say zero before it, so records are missing before it or it was rewritten"
    When I copy the log "<tmp>/evidence/audit.jsonl" to "<tmp>/reversed.jsonl"
    And I reverse the records of "<tmp>/reversed.jsonl"
    And I run "signer-cli audit verify <tmp>/reversed.jsonl"
    Then it fails
    And stderr contains "reversed.jsonl: line 1 of 6 does not start the chain"
    When I copy the log "<tmp>/evidence/audit.jsonl" to "<tmp>/garbled.jsonl"
    And I replace record 2 in "<tmp>/garbled.jsonl" with the line "not a record"
    And I run "signer-cli audit verify <tmp>/garbled.jsonl"
    Then it fails
    And stderr contains "garbled.jsonl: line 2 of 6 is not an audit record"
    When I copy the log "<tmp>/evidence/audit.jsonl" to "<tmp>/tail.jsonl"
    And I replace record 2 in "<tmp>/tail.jsonl" with the line "not a record, \"prev_tag\":\"0000000000000000000000000000000000000000000000000000000000000000\"}"
    And I run "signer-cli audit verify <tmp>/tail.jsonl"
    Then it fails
    And stderr contains "tail.jsonl: line 2 of 6 is not an audit record"

  Scenario: What the chain does not see: a log cut short, or its last record changed
    The chain joins each record to the one before it. Nothing after the last
    record says its tag, and nothing in the file says how long the log was.
    When I run "signer-cli digest --hash <digest> --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    When I run "signer-cli audit verify <tmp>/evidence/audit.jsonl"
    Then it succeeds
    And I note the head tag
    When I copy the log "<tmp>/evidence/audit.jsonl" to "<tmp>/last.jsonl"
    And I cut the last record off "<tmp>/evidence/audit.jsonl"
    And I run "signer-cli audit verify <tmp>/evidence/audit.jsonl"
    Then it succeeds
    And stdout contains "audit chain OK (5 records)"
    And the head tag is another one
    When I change the decision of record 6 in "<tmp>/last.jsonl" to "forged"
    And I run "signer-cli audit verify <tmp>/last.jsonl"
    Then it succeeds
    And stdout contains "audit chain OK (6 records)"
    And the head tag is another one
