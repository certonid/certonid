# Certonid [![Build and Release](https://github.com/certonid/certonid/actions/workflows/build-and-release.yml/badge.svg)](https://github.com/certonid/certonid/actions/workflows/build-and-release.yml)

Certonid is a serverless SSH certificate authority (CA). Your servers trust one CA key, and people get short-lived SSH certificates signed by that key, so you no longer copy public keys to every server.

It consists of two parts:

- **Serverless function**: an AWS Lambda function that holds the CA key and signs certificates.
- **CLI** (`certonid`): requests a certificate from the function, caches it, and can add it to `ssh-agent`.

![certonid-schema](https://user-images.githubusercontent.com/98444/109483362-cdfcc300-7a87-11eb-8453-fa9d2c6d930a.png)

## Features

- Short-lived user and host certificates, 30 minutes by default
- Access controlled by AWS IAM: only users who may invoke the function get certificates
- Optional [KMS authentication](https://github.com/certonid/certonid/wiki/KMS-authentication), so people can only get certificates for their own username
- CA key stored as an encrypted file, or kept inside [AWS KMS](docs/aws-kms-ca.md) so it never leaves AWS
- Failover to functions in other regions
- Works from `~/.ssh/config`: SSH requests a fresh certificate when the cached one expires

## Installation

Download the CLI and the serverless function from the [releases page](https://github.com/certonid/certonid/releases).

On macOS or Linux you can install the CLI with [Homebrew](https://docs.brew.sh/Taps):

```bash
brew install certonid/tap/certonid
```

## Documentation

The documentation lives in the [wiki](https://github.com/certonid/certonid/wiki):

- [Getting Started](https://github.com/certonid/certonid/wiki/Getting-Started): create the CA, deploy the function, issue the first certificate
- [Serverless Config](https://github.com/certonid/certonid/wiki/Serverless-Config): settings of the Lambda function
- [Certonid CLI Config](https://github.com/certonid/certonid/wiki/Certonid-CLI-Config): settings and commands of the CLI
- [SSH Usage](https://github.com/certonid/certonid/wiki/SSH-Usage): use certificates from your SSH config or `ssh-agent`
- [KMS authentication](https://github.com/certonid/certonid/wiki/KMS-authentication): tie certificates to AWS IAM users

In this repository:

- [AWS KMS key as SSH CA](docs/aws-kms-ca.md)
- Example configs for the [CLI](cli/config.example.yml) and the [serverless function](serverless/certonid.example.yml)

## AWS Terraform module

The [Certonid AWS Terraform module](https://registry.terraform.io/modules/certonid/certonid/aws/latest) automates the setup on AWS.

## Articles

 - [[English] Certonid — the SSH Certificate Authority Deployed on AWS Lambda](https://mailtrap.io/blog/certonid/)
 - [[Russian] Certonid — SSH центр сертификации, который работает на AWS Lambda](https://dou.ua/lenta/articles/certonid-ssh/)

## Verifying release binaries

Each release contains `checksums.txt`, signed with a GPG key. Download `checksums.txt` and `checksums.txt.sig` and verify the signature:

```bash
$ gpg --verify checksums.txt.sig checksums.txt
gpg: Signature made Fri Jul 22 17:24:40 2022 EEST
gpg:                using RSA key 36E7986334C6DE2B41A29537A77A9969BEFF93AE
gpg: Good signature from "Certonid Sign Key (Certonid Sign Key) <leopard.not.a+certonid@gmail.com>"
```

Then check the archive you downloaded against `checksums.txt`. Each archive also comes with an [SBOM file](https://www.ntia.gov/SBOM).

## Development

Build both parts:

```shell
$ cd serverless && GOOS=linux go build -o serverless main.go
$ cd ..
$ cd cli && go build -o certonid main.go
```

The repository contains several Go modules. Run all tests through a Go workspace (`go.work` is not committed):

```shell
$ go work init
$ go work use ./adapters ./proto ./cli ./serverless ./utils ./kmsauth
$ go test ./adapters/... ./proto/... ./cli/... ./serverless/... ./utils/... ./kmsauth/...
```

The tests need no AWS account: AWS Lambda and KMS are replaced by local fakes.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).
