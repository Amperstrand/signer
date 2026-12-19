# Story fixtures

`router-001.lab.invalid.csr.der` is the certificate request the wire-level
stories submit. It was made with OpenSSL, and the private key was discarded
right after: a request proves possession of its key when it is made, and the
signer verifies that proof, so the key is never needed again.

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout key.pem -subj /CN=router-001.lab.invalid \
  -addext subjectAltName=DNS:router-001.lab.invalid \
  -addext keyUsage=digitalSignature \
  -outform DER -out router-001.lab.invalid.csr.der
```

It is a file rather than a request generated during the story because OpenSSL
signs requests with a random ECDSA nonce, so the length of a fresh request
varies by a byte or two, and the walkthrough pages show that length on the
wire. The stories that go through the command line still generate a request
with OpenSSL, to show how it is done.
