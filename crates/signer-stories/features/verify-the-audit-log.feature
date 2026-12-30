Feature: Verify the audit log
  As an auditor, I want to check that a device's audit log is whole, so that
  I can tell whether a record was changed, removed or reordered after the
  device wrote it. Each record carries the tag of the record before it, and
  `signer-cli audit verify` checks the chain from the lines alone, with no
  device.

  The first record of a log is the key's: before the device answers
  anything, it writes how it made its key, from which generator, with how
  many resets of that generator on the way. A device whose generator fails
  one of the checks makes no key and writes no record, and says why.

  What the chain cannot see is shown with the rest. A log cut short at its
  end, or one rewritten from its first line, verifies, to another head tag.
  The head tag is what tells, so it is a contract and not a convention: an
  export writes it beside the log, and `audit verify --expect-head` refuses
  a log whose head tag is not the one the auditor kept. What that does not
  close is shown too: the tag is worth where it was kept. One read from
  beside the log says nothing about a log changed together with it, and the
  head still has no home on the device.

  Background:
    Given a message "release image, hashed by the pipeline"

  Scenario: The first record says how the device's key was made
    The device makes its key from its generator before it answers anything,
    and the first record of its log says which generator, how many times it
    had been reset, and that every word differed from the one before it.
    The simulator's generator is the operating system's; the firmware's is
    the chip's own. Nothing of the key is in the record.
    When I run "signer-cli digest --hash <digest> --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    And the first record of "<tmp>/evidence/audit.jsonl" says key 1 was made from "host-os" after 0 resets, the continuous test passed
    When I run "signer-cli audit verify <tmp>/evidence/audit.jsonl"
    Then it succeeds
    And stdout contains "audit chain OK (7 records)"

  Scenario: A generator that fails the checks makes no key, and writes no record
    The simulator can be started on a generator that fails a check, to see
    what a device does then: it makes no key, writes no root and no record,
    and says why.
    When I run "trusted-sim --card-port 0 --fixtures <tmp>/faulty/fixtures --audit <tmp>/faulty/audit.jsonl --rng repeating"
    Then it fails
    And stderr contains "trusted-sim: the random generator refused: a word repeated the one before it"
    And the file "<tmp>/faulty/audit.jsonl" does not exist
    When I run "trusted-sim --card-port 0 --fixtures <tmp>/faulty/fixtures --audit <tmp>/faulty/audit.jsonl --rng faulting"
    Then it fails
    And stderr contains "trusted-sim: the random generator refused: it reported a fault after being reset more times than allowed"
    And the file "<tmp>/faulty/audit.jsonl" does not exist

  Scenario: A log the device wrote verifies
    When I run "signer-cli digest --hash <digest> --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    And the device audit log shows 1 approved signing operation
    When I run "signer-cli audit verify <tmp>/evidence/audit.jsonl"
    Then it succeeds
    And stdout contains "audit chain OK (7 records)"
    And stdout contains "/head tag: [0-9a-f]{64}/"
    And I note the head tag
    When I run "signer-cli audit verify --json <tmp>/evidence/audit.jsonl"
    Then it succeeds
    And the JSON has:
      | verified | true |
      | records  | 7    |
    And the head tag is the one noted

  Scenario: A record changed after the device wrote it is found
    When I run "signer-cli digest --hash <digest> --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    When I change the decision of record 5 in "<tmp>/evidence/audit.jsonl" to "overruled"
    And I run "signer-cli audit verify <tmp>/evidence/audit.jsonl"
    Then it fails
    And stderr contains "audit.jsonl: line 6 of 7 does not follow from line 5: a record was changed, removed or reordered there or before it"

  Scenario: A record removed is found
    When I run "signer-cli digest --hash <digest> --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    When I remove record 5 from "<tmp>/evidence/audit.jsonl"
    And I run "signer-cli audit verify <tmp>/evidence/audit.jsonl"
    Then it fails
    And stderr contains "audit.jsonl: line 5 of 6 does not follow from line 4: a record was changed, removed or reordered there or before it"

  Scenario: The first record gone, the order changed, or a line that is not a record
    When I run "signer-cli digest --hash <digest> --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    When I copy the log "<tmp>/evidence/audit.jsonl" to "<tmp>/nofirst.jsonl"
    And I cut the first record off "<tmp>/nofirst.jsonl"
    And I run "signer-cli audit verify <tmp>/nofirst.jsonl"
    Then it fails
    And stderr contains "nofirst.jsonl: line 1 of 6 does not start the chain: the first record must say zero before it, so records are missing before it or it was rewritten"
    When I copy the log "<tmp>/evidence/audit.jsonl" to "<tmp>/reversed.jsonl"
    And I reverse the records of "<tmp>/reversed.jsonl"
    And I run "signer-cli audit verify <tmp>/reversed.jsonl"
    Then it fails
    And stderr contains "reversed.jsonl: line 1 of 7 does not start the chain"
    When I copy the log "<tmp>/evidence/audit.jsonl" to "<tmp>/garbled.jsonl"
    And I replace record 2 in "<tmp>/garbled.jsonl" with the line "not a record"
    And I run "signer-cli audit verify <tmp>/garbled.jsonl"
    Then it fails
    And stderr contains "garbled.jsonl: line 2 of 7 is not an audit record"
    When I copy the log "<tmp>/evidence/audit.jsonl" to "<tmp>/tail.jsonl"
    And I replace record 2 in "<tmp>/tail.jsonl" with the line "not a record, \"prev_tag\":\"0000000000000000000000000000000000000000000000000000000000000000\"}"
    And I run "signer-cli audit verify <tmp>/tail.jsonl"
    Then it fails
    And stderr contains "tail.jsonl: line 2 of 7 is not an audit record"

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
    And stdout contains "audit chain OK (6 records)"
    And the head tag is another one
    When I change the decision of record 7 in "<tmp>/last.jsonl" to "forged"
    And I run "signer-cli audit verify <tmp>/last.jsonl"
    Then it succeeds
    And stdout contains "audit chain OK (7 records)"
    And the head tag is another one

  Scenario: The head tag kept is a contract: a log cut short at its end is refused by --expect-head
    The chain of the lines present is whole whether the log ended there or
    was cut. The head tag an auditor kept when the log was taken is what
    tells: `--expect-head` holds the log to it, and a log that verifies to
    another head is refused, with both tags shown.
    When I run "signer-cli digest --hash <digest> --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    When I run "signer-cli audit verify <tmp>/evidence/audit.jsonl"
    Then it succeeds
    And I note the head tag
    And the file "<tmp>/evidence/audit.head" holds the head tag noted
    When I run "signer-cli audit verify --expect-head <head> <tmp>/evidence/audit.jsonl"
    Then it succeeds
    And stdout contains "audit chain OK (7 records)"
    And stdout contains "head tag is the one expected"
    When I run "signer-cli audit verify --expect-head <head> --json <tmp>/evidence/audit.jsonl"
    Then it succeeds
    And the JSON has:
      | verified      | true           |
      | records       | 7              |
      | expected_head | /[0-9a-f]{64}/ |
    And the JSON field "expected_head" is the head tag noted
    When I copy the log "<tmp>/evidence/audit.jsonl" to "<tmp>/whole.jsonl"
    And I cut the last record off "<tmp>/evidence/audit.jsonl"
    And I run "signer-cli audit verify --expect-head <head> <tmp>/evidence/audit.jsonl"
    Then it fails
    And stderr contains "audit.jsonl: 6 records verify among themselves, but to another head tag than the one expected: the log is cut short at its end, its last record was changed, or it was rewritten from its first line"
    When I empty the log "<tmp>/evidence/audit.jsonl"
    And I run "signer-cli audit verify --expect-head <head> <tmp>/evidence/audit.jsonl"
    Then it fails
    And stderr contains "audit.jsonl: the log holds no record, so its head tag is zero, not the one expected: the log is cut short at its end"
    When I change the decision of record 7 in "<tmp>/whole.jsonl" to "forged"
    And I run "signer-cli audit verify --expect-head <head> <tmp>/whole.jsonl"
    Then it fails
    And stderr contains "whole.jsonl: 7 records verify among themselves, but to another head tag than the one expected"
    When I run "signer-cli audit verify --expect-head not-a-tag <tmp>/whole.jsonl"
    Then it fails
    And stderr contains "--expect-head takes a head tag, 64 hexadecimal digits"

  Scenario: An export holds the log and its head tag together
    `audit export` copies a log that verifies into a directory of an
    auditor's, byte for byte, and writes its head tag beside it. The same
    two files are what `--evidence-dir` keeps for a run. A log that does
    not verify is not exported, and an export does not replace an earlier
    one.
    When I run "signer-cli digest --hash <digest> --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    When I run "signer-cli audit export --out <tmp>/taken <tmp>/evidence/audit.jsonl"
    Then it succeeds
    And stdout contains "audit chain OK (7 records)"
    And stdout contains "/exported to .*\/taken: audit\.jsonl, audit\.head/"
    And I note the head tag
    Then the file "<tmp>/taken/audit.jsonl" is the log "<tmp>/evidence/audit.jsonl", byte for byte
    And the file "<tmp>/taken/audit.head" holds the head tag noted
    When I run "signer-cli audit verify --expect-head <head> <tmp>/taken/audit.jsonl"
    Then it succeeds
    When I run "signer-cli audit export --json --out <tmp>/again <tmp>/evidence/audit.jsonl"
    Then it succeeds
    And the JSON has:
      | verified | true           |
      | records  | 7              |
      | head_tag | /[0-9a-f]{64}/ |
    And the head tag is the one noted
    When I run "signer-cli audit export --out <tmp>/taken <tmp>/evidence/audit.jsonl"
    Then it fails
    And stderr contains "already exists: an export does not replace an earlier one; name another directory with --out"
    And the file "<tmp>/taken/audit.jsonl" is the log "<tmp>/evidence/audit.jsonl", byte for byte
    When I copy the log "<tmp>/evidence/audit.jsonl" to "<tmp>/nofirst.jsonl"
    And I cut the first record off "<tmp>/nofirst.jsonl"
    And I run "signer-cli audit export --out <tmp>/broken <tmp>/nofirst.jsonl"
    Then it fails
    And stderr contains "nofirst.jsonl: line 1 of 6 does not start the chain: the first record must say zero before it, so records are missing before it or it was rewritten"
    And the file "<tmp>/broken/audit.jsonl" does not exist

  Scenario: What the contract does not close: a tag taken from beside the log
    `--expect-head` holds a log to the tag it is given, and no further. A
    tag read from beside the log says nothing about a log changed together
    with it: here the export is cut, its `audit.head` is rewritten by the
    same hand, and the pair verifies. The tag kept from the whole log, out
    of band, still refuses it. The head has no home on the device.
    When I run "signer-cli digest --hash <digest> --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    When I run "signer-cli audit verify <tmp>/evidence/audit.jsonl"
    Then it succeeds
    And I note the head tag
    When I run "signer-cli audit export --out <tmp>/taken <tmp>/evidence/audit.jsonl"
    Then it succeeds
    When I cut the last record off "<tmp>/taken/audit.jsonl"
    And I write the head tag of the log "<tmp>/taken/audit.jsonl" to "<tmp>/taken/audit.head"
    And I run "signer-cli audit verify --expect-head <beside> <tmp>/taken/audit.jsonl"
    Then it succeeds
    And stdout contains "audit chain OK (6 records)"
    And stdout contains "head tag is the one expected"
    When I run "signer-cli audit verify --expect-head <head> <tmp>/taken/audit.jsonl"
    Then it fails
    And stderr contains "taken/audit.jsonl: 6 records verify among themselves, but to another head tag than the one expected"
