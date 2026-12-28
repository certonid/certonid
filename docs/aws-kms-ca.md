# AWS KMS SSH CA

Certonid can use an AWS-generated RSA or ECDSA asymmetric KMS key without loading a CA
private key or passphrase. The default `ca.storage: file` backend remains
available. The CLI and Lambda JSON request and response formats are unchanged.

```yaml
ca:
  storage: aws_kms
  kms:
    region: us-east-2
    key_id: arn:aws:kms:us-east-2:123456789012:key/EXAMPLE
    # profile: development  # Optional. Use the execution role on Lambda.
```

`ca.kms.key_id` is required for this backend. Credentials and region use the
normal AWS SDK resolution rules. Set `ca.kms.region` to override the SDK region.
If `ca.kms` is present, `ca.storage` must be `aws_kms`. Incomplete or inconsistent
KMS configuration is rejected without falling back to the file backend.

The file path, encryption and passphrase settings are ignored in KMS mode.
Aliases resolve to the actual key ARN from `GetPublicKey`. Signing uses that
same key for the request.

Use a `SIGN_VERIFY` key with one of these key specs. Certonid picks the signing
algorithm from the key spec, there is no setting for it:

| KMS key spec | KMS signing algorithm | SSH certificate signature |
|---|---|---|
| `RSA_2048`, `RSA_3072`, `RSA_4096` | `RSASSA_PKCS1_V1_5_SHA_512` | `rsa-sha2-512` |
| `ECC_NIST_P256` | `ECDSA_SHA_256` | `ecdsa-sha2-nistp256` |
| `ECC_NIST_P384` | `ECDSA_SHA_384` | `ecdsa-sha2-nistp384` |
| `ECC_NIST_P521` | `ECDSA_SHA_512` | `ecdsa-sha2-nistp521` |

Certonid passes the SSH library's digest to KMS with `MessageType=DIGEST` and
verifies the returned signature against the public key. The CA key type does not
restrict the subject key: an RSA CA can sign an Ed25519 user key, for example.
RSA-PSS, `ECC_SECG_P256K1` and Ed25519 KMS keys are not supported.

Grant the Lambda execution role these permissions on the CA key only:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "kms:GetPublicKey",
      "Resource": "arn:aws:kms:us-east-2:123456789012:key/EXAMPLE"
    },
    {
      "Effect": "Allow",
      "Action": "kms:Sign",
      "Resource": "arn:aws:kms:us-east-2:123456789012:key/EXAMPLE",
      "Condition": {
        "StringEquals": {
          "kms:SigningAlgorithm": "RSASSA_PKCS1_V1_5_SHA_512",
          "kms:MessageType": "DIGEST"
        }
      }
    }
  ]
}
```

For an ECDSA key, replace the `kms:SigningAlgorithm` value with the algorithm
from the table above, for example `ECDSA_SHA_256`.

The key policy must permit those grants. Users do not need `Sign` on the CA key.

The backend only replaces where the CA private key lives. Request handling is
unchanged: KMSAuth, certificate types, TTLs, principals, options and extensions
work as they do with a file CA. KMS does not authenticate callers or enforce
certificate policy, so keep the KMSAuth key and its permissions separate from
the CA signing key.

Package the Linux executable as `bootstrap` with `certonid.yml` at the ZIP root
for the `provided.al2023` Lambda runtime. No CA file or passphrase is needed.

Export the public trust anchor only:

```sh
aws kms get-public-key --key-id "$CA_KEY_ARN" --query PublicKey --output text |
  base64 -d > ca.pub.der
openssl pkey -pubin -inform DER -in ca.pub.der -out ca.pub.pem
ssh-keygen -i -m PKCS8 -f ca.pub.pem > ca.pub
ssh-keygen -lf ca.pub
```

Verify the ARN and fingerprint before adding `ca.pub` to the server's
`TrustedUserCAKeys` file. Disabling signing or removing Lambda's permission stops
new issuance. Already issued certificates remain valid until they expire or the
server's trust or revocation settings change.

References: [KMS Sign](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html),
[KMS GetPublicKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html),
[KMS conditions](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html).
