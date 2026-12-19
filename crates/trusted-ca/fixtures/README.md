# CSR fixtures

Synthetic PKCS#10 certificates used by the `trusted-ca` unit tests. They are
generated test data, not production identities. `csr_good.der` is the
positive case; the others exercise wrong SAN, missing keyUsage, and an
unsupported extension. The private key used to generate them is not stored
in this repository.
