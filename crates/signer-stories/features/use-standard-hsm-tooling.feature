Feature: Use standard HSM tooling
  As an operator who already knows PKCS#11 tools, I want the signer to appear
  as a read-only token so that pkcs11-tool and OpenSSL can use its CA key
  without knowing anything about this project.

  The module is built on native-pkcs11. It signs 32-byte digests with
  CKM_ECDSA and returns the raw r || s pair of PKCS#11 v2.40 section 2.3.1;
  OpenSSL's provider converts it to DER for X.509 by itself.

  Background:
    Given the simulator is running with automatic approval
    And a message "hello from the token"

  @needs-pkcs11-tool
  Scenario: List the token with pkcs11-tool
    When I run "pkcs11-tool --module <module> --show-info --list-slots --list-mechanisms"
    Then it succeeds
    And stdout contains "Cryptoki version 2.40"
    And stdout contains "login required, token initialized, PIN initialized, readonly"
    And stdout contains "ECDSA, keySize={256,256}, sign, EC F_P, EC OID, EC uncompressed"

  @needs-pkcs11-tool
  Scenario: List the token's objects with pkcs11-tool
    When I run "pkcs11-tool --module <module> --list-objects --login --pin 123456 2>/dev/null"
    Then it succeeds
    And the token offers the objects:
      | ca-root        |
      | ca-root-cert   |
      | ca-root-public |

  @needs-pkcs11-tool
  Scenario: Export the CA certificate from the token
    When I run "pkcs11-tool --module <module> --read-object --type cert --id 01 --output-file <tmp>/ca.der"
    Then it succeeds
    And the file "<tmp>/ca.der" is the simulator's CA certificate

  @needs-pkcs11-tool
  Scenario: Sign a digest with pkcs11-tool and verify it with OpenSSL
    When I run "pkcs11-tool --module <module> --login --pin 123456 --sign --mechanism ECDSA --input-file <tmp>/message.sha256 --output-file <tmp>/raw.sig"
    Then it succeeds
    And the file "<tmp>/raw.sig" is 64 bytes
    When I run "pkcs11-tool --module <module> --read-object --type cert --id 01 --output-file <tmp>/ca.der"
    And I run "openssl x509 -inform DER -in <tmp>/ca.der -pubkey -noout -out <tmp>/ca-pub.pem"
    Then it succeeds
    And the exported signature "<tmp>/raw.sig" verifies with OpenSSL
    And the device audit log shows 1 approved signing operation

  @needs-pkcs11-tool
  Scenario: A wrong PIN is refused
    When I run "pkcs11-tool --module <module> --login --pin wrongpin --list-objects"
    Then it fails
    And stderr contains "CKR_PIN_INCORRECT"
    And nothing was signed

  @needs-pkcs11-tool
  Scenario: A forked child gets a module of its own
    Hosts fork, and a child inherits everything its parent had: the module's
    state, and the simulator behind the token. OpenSC's own fork test asks
    for one thing, that the child can initialize the module. It can, and
    what it does with the module never reaches its parent's simulator.

    When I run "pkcs11-tool --module <module> --test-fork"
    Then it succeeds
    And stdout contains "*** Calling C_Initialize in forked child process ***"
    And nothing was signed

  @needs-openssl-provider
  Scenario: Load the key through OpenSSL's PKCS#11 provider
    Given OpenSSL's PKCS#11 provider is configured
    When I run "OPENSSL_CONF=<tmp>/openssl.cnf openssl pkey -provider pkcs11 -in pkcs11:id=%01;type=private -noout -text"
    Then it succeeds
    And stdout contains "PKCS11 EC Private Key (256 bits)"
    And stdout contains "Can't export and print private key data"

  @needs-openssl-provider
  @needs-pkcs11-tool
  Scenario: Sign a message through OpenSSL's PKCS#11 provider
    Given OpenSSL's PKCS#11 provider is configured
    When I run "OPENSSL_CONF=<tmp>/openssl.cnf openssl pkeyutl -provider pkcs11 -inkey pkcs11:id=%01;type=private -sign -rawin -in <tmp>/message -out <tmp>/provider.sig"
    Then it succeeds
    When I run "pkcs11-tool --module <module> --read-object --type cert --id 01 --output-file <tmp>/ca.der"
    And I run "openssl x509 -inform DER -in <tmp>/ca.der -pubkey -noout -out <tmp>/ca-pub.pem"
    And I run "openssl dgst -sha256 -verify <tmp>/ca-pub.pem -signature <tmp>/provider.sig <tmp>/message"
    Then it succeeds
    And stdout contains "Verified OK"
    And the device audit log shows 1 approved signing operation

  @needs-openssl-provider
  Scenario: Issue a certificate with openssl ca, signed by the token
    Given OpenSSL's PKCS#11 provider is configured
    And an openssl ca configuration for the token
    And a certificate request for "web-01.lab.invalid"
    When I run "OPENSSL_CONF=<tmp>/openssl.cnf openssl ca -config <tmp>/ca.cnf -provider pkcs11 -batch -notext -in <tmp>/request.pem -out <tmp>/web-01.pem -days 30 2>/dev/null"
    Then it succeeds
    And OpenSSL verifies the certificate "<tmp>/web-01.pem" against the CA root
    And the certificate "<tmp>/web-01.pem" says:
      | subject=CN=web-01.lab.invalid |
      | CA:FALSE                        |
      | Digital Signature               |
    And the device audit log shows 1 approved signing operation
