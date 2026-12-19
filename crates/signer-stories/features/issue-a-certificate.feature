Feature: Issue a certificate
  As a certificate authority operator, I want the CA key to stay on the signer
  so that no host computer holds it. The device reads the request itself,
  checks it against a narrow policy, shows me exactly what it will issue, and
  builds the certificate itself before signing.

  Background:
    Given a certificate request for "router-001.lab.invalid"

  Scenario: Issue a certificate for a device on the lab network
    When I run "signer-cli ca issue --csr <tmp>/request.csr --out <tmp>/router.der --json --evidence-dir <tmp>/evidence"
    Then it succeeds
    And the device showed the review:
      | CA (issuer) | Trusted Terminal Test CA          |
      | Subject CN  | router-001.lab.invalid             |
      | SANs (DNS)  | router-001.lab.invalid             |
      | Public key  | EC P-256 (secp256r1)               |
      | Key usage   | digitalSignature                   |
      | Type        | End-entity certificate (CA:FALSE)  |
    And the JSON has:
      | certificate_len | /^[0-9]+$/ |
    When I run "openssl x509 -inform DER -in <tmp>/router.der -out <tmp>/router.pem"
    Then it succeeds
    And OpenSSL verifies the certificate "<tmp>/router.pem" against the CA root
    And the certificate "<tmp>/router.pem" says:
      | subject=CN = router-001.lab.invalid                              |
      | issuer=O = Trusted Terminal Test CA, CN = Trusted Terminal Test CA |
      | CA:FALSE                                                         |
      | Digital Signature                                                |
      | DNS:router-001.lab.invalid                                       |
    And the device audit log shows 1 approved signing operation

  Scenario: The device policy refuses a name outside the lab domain
    Given a certificate request for "host.example.com"
    When I run "signer-cli ca issue --csr <tmp>/request.csr --out <tmp>/host.der --json --evidence-dir <tmp>/evidence"
    Then it fails
    And the device refused with status word "0x6985"
    And nothing was signed

  Scenario: A request altered after it was signed fails proof of possession
    The device checks a request against the public key inside it, so a changed
    request cannot ride on someone else's signature.

    Given a certificate request altered after it was signed
    When I run "signer-cli ca issue --csr <tmp>/request.csr --out <tmp>/router.der --json --evidence-dir <tmp>/evidence"
    Then it fails
    And the device refused with status word "0x6985"
    And nothing was signed
