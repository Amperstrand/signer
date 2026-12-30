Feature: A login does not outlive its host
  As the owner of the device, I want a login that the host has stopped using
  to end on its own, so that a card left in its reader is not left unlocked
  for whoever comes next.

  The bound is two minutes without an APDU, counted on the device's own
  clock while no request is open on it; it is a constant of the device, and
  no host can make it longer. In the simulator time passes when the console
  is told to let it; on the firmware the device's timer counts it by itself.

  Background:
    Given the simulator is running
    And the host has selected the applet and verified the PIN

  Scenario: A login left idle for longer than the bound ends, and the PIN is needed again
    The host logs in and goes away without logging out. Past the bound the
    device ends the login on its own, before the host asks for anything,
    and writes one record of why. The next request is refused as before any
    PIN, until the PIN is given again.

    When 121 seconds pass without the host
    Then the device says its login is over
    When the host begins a digest request
    Then the card answers "0x6982"
    And nothing was signed
    And the audit log holds 1 idle timeout
    When the host tries the PIN "123456"
    Then the card answers "0x9000"
    When the host begins a digest request
    Then the card answers "0x9000"
    And the audit log holds 1 idle timeout

  Scenario: Well within the bound, the login holds
    The simulator's clock is the host's, moved forward, and a full run of
    the stories has other scenarios running beside it: real time passes
    between the login and the moving of the clock. So the story keeps ten
    seconds away from the bound. The bound itself, to the millisecond, is
    pinned by the card's tests, on a clock that stands still.

    When 110 seconds pass without the host
    Then the device says its login holds
    When the host begins a digest request
    Then the card answers "0x9000"
    And the audit log holds 0 idle timeouts

  Scenario: A request open on the device is ended by its own bound, not by the idle bound
    A review waiting for a person is not an idle login. It is bounded by the
    session's own two minutes from when it opened, and when those pass it
    ends without a signature: nothing of it can be approved, committed or
    fetched, and the PIN goes with it.

    Given a message "hello"
    And the host submits the digest for review
    When 121 seconds pass without the host
    Then the device says its login is over
    When the host commits
    Then the card answers "0x6982"
    And nothing was signed
    And the audit log holds 0 idle timeouts
    And the audit log holds 1 session timeout
