package signer

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"io"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"golang.org/x/crypto/ssh"
)

// KMSSigningAPI is the subset of KMS needed by an RSA SSH CA.
type KMSSigningAPI interface {
	GetPublicKey(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Sign(context.Context, *kms.SignInput, ...func(*kms.Options)) (*kms.SignOutput, error)
}

// kmsSigner is request scoped: its context must never be reused across invocations.
type kmsSigner struct {
	ctx       context.Context
	client    KMSSigningAPI
	keyARN    string
	publicKey *rsa.PublicKey
}

var _ crypto.Signer = (*kmsSigner)(nil)

func (s *kmsSigner) Public() crypto.PublicKey {
	return s.publicKey
}

func (s *kmsSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if _, pss := opts.(*rsa.PSSOptions); pss {
		return nil, fmt.Errorf("KMS SSH CA does not support RSA-PSS")
	}
	if opts == nil || opts.HashFunc() != crypto.SHA512 || len(digest) != crypto.SHA512.Size() {
		return nil, fmt.Errorf("KMS SSH CA requires a SHA-512 digest")
	}
	result, err := s.client.Sign(s.ctx, &kms.SignInput{
		KeyId:            aws.String(s.keyARN),
		Message:          digest,
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: types.SigningAlgorithmSpecRsassaPkcs1V15Sha512,
	})
	if err != nil {
		return nil, fmt.Errorf("KMS sign: %w", err)
	}
	if result == nil || aws.ToString(result.KeyId) != s.keyARN || result.SigningAlgorithm != types.SigningAlgorithmSpecRsassaPkcs1V15Sha512 {
		return nil, fmt.Errorf("KMS returned an unexpected signing key or algorithm")
	}
	if err := rsa.VerifyPKCS1v15(s.publicKey, crypto.SHA512, digest, result.Signature); err != nil {
		return nil, fmt.Errorf("verify KMS signature: %w", err)
	}
	return result.Signature, nil
}

// NewKMS loads only the public key and delegates signing to AWS KMS. Aliases are
// resolved to the returned key ARN so an alias update cannot change the signing key.
func NewKMS(ctx context.Context, client KMSSigningAPI, keyID string) (*KeySigner, error) {
	if strings.TrimSpace(keyID) == "" {
		return nil, fmt.Errorf("ca.kms.key_id is required")
	}
	result, err := client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(keyID)})
	if err != nil {
		return nil, fmt.Errorf("KMS get public key: %w", err)
	}
	if result == nil {
		return nil, fmt.Errorf("KMS SSH CA requires a SIGN_VERIFY key with a key ARN")
	}
	keyARN := aws.ToString(result.KeyId)
	if !strings.HasPrefix(keyARN, "arn:") || !strings.Contains(keyARN, ":key/") || result.KeyUsage != types.KeyUsageTypeSignVerify {
		return nil, fmt.Errorf("KMS SSH CA requires a SIGN_VERIFY key with a key ARN")
	}
	var bits int
	switch result.KeySpec {
	case types.KeySpecRsa2048:
		bits = 2048
	case types.KeySpecRsa3072:
		bits = 3072
	case types.KeySpecRsa4096:
		bits = 4096
	default:
		return nil, fmt.Errorf("KMS SSH CA requires an RSA key")
	}
	supported := false
	for _, algorithm := range result.SigningAlgorithms {
		if algorithm == types.SigningAlgorithmSpecRsassaPkcs1V15Sha512 {
			supported = true
			break
		}
	}
	if !supported {
		return nil, fmt.Errorf("KMS key does not support RSA PKCS#1 SHA-512")
	}
	publicKey, err := x509.ParsePKIXPublicKey(result.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("parse KMS public key: %w", err)
	}
	rsaKey, ok := publicKey.(*rsa.PublicKey)
	if !ok || rsaKey.N.BitLen() != bits {
		return nil, fmt.Errorf("KMS public key does not match its RSA key spec")
	}
	ca, err := ssh.NewSignerFromSigner(&kmsSigner{
		ctx:       ctx,
		client:    client,
		keyARN:    keyARN,
		publicKey: rsaKey,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize KMS SSH signer: %w", err)
	}
	return NewFromSigner(ca)
}
