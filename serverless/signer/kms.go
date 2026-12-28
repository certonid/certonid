package signer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"golang.org/x/crypto/ssh"
)

// KMSSigningAPI is the subset of KMS needed by an SSH CA.
type KMSSigningAPI interface {
	GetPublicKey(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Sign(context.Context, *kms.SignInput, ...func(*kms.Options)) (*kms.SignOutput, error)
}

// kmsKeySpec describes how one kind of KMS key signs SSH certificates: the KMS
// algorithm, the digest SSH computes for that key type, and what the public key
// must look like.
type kmsKeySpec struct {
	algorithm types.SigningAlgorithmSpec
	hash      crypto.Hash
	rsaBits   int            // RSA keys
	curve     elliptic.Curve // ECDSA keys
}

// kmsKeySpecs lists the supported CA keys. RSA signs rsa-sha2-512. Each NIST
// curve has the one digest SSH defines for it (ecdsa-sha2-nistp256/384/521).
var kmsKeySpecs = map[types.KeySpec]kmsKeySpec{
	types.KeySpecRsa2048:     {algorithm: types.SigningAlgorithmSpecRsassaPkcs1V15Sha512, hash: crypto.SHA512, rsaBits: 2048},
	types.KeySpecRsa3072:     {algorithm: types.SigningAlgorithmSpecRsassaPkcs1V15Sha512, hash: crypto.SHA512, rsaBits: 3072},
	types.KeySpecRsa4096:     {algorithm: types.SigningAlgorithmSpecRsassaPkcs1V15Sha512, hash: crypto.SHA512, rsaBits: 4096},
	types.KeySpecEccNistP256: {algorithm: types.SigningAlgorithmSpecEcdsaSha256, hash: crypto.SHA256, curve: elliptic.P256()},
	types.KeySpecEccNistP384: {algorithm: types.SigningAlgorithmSpecEcdsaSha384, hash: crypto.SHA384, curve: elliptic.P384()},
	types.KeySpecEccNistP521: {algorithm: types.SigningAlgorithmSpecEcdsaSha512, hash: crypto.SHA512, curve: elliptic.P521()},
}

// matches reports whether the public key returned by KMS is the kind of key its key spec promises.
func (spec kmsKeySpec) matches(publicKey crypto.PublicKey) bool {
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		return spec.rsaBits != 0 && key.N.BitLen() == spec.rsaBits
	case *ecdsa.PublicKey:
		return spec.curve != nil && key.Curve == spec.curve
	default:
		return false
	}
}

// kmsSigner is request scoped: its context must never be reused across invocations.
type kmsSigner struct {
	ctx       context.Context
	client    KMSSigningAPI
	keyARN    string
	publicKey crypto.PublicKey // *rsa.PublicKey or *ecdsa.PublicKey
	algorithm types.SigningAlgorithmSpec
	hash      crypto.Hash
}

var _ crypto.Signer = (*kmsSigner)(nil)

func (s *kmsSigner) Public() crypto.PublicKey {
	return s.publicKey
}

func (s *kmsSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if _, pss := opts.(*rsa.PSSOptions); pss {
		return nil, fmt.Errorf("KMS SSH CA does not support RSA-PSS")
	}
	if s.hash == 0 || opts == nil || opts.HashFunc() != s.hash || len(digest) != s.hash.Size() {
		return nil, fmt.Errorf("KMS SSH CA requires a %v digest", s.hash)
	}
	result, err := s.client.Sign(s.ctx, &kms.SignInput{
		KeyId:            aws.String(s.keyARN),
		Message:          digest,
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: s.algorithm,
	})
	if err != nil {
		return nil, fmt.Errorf("KMS sign: %w", err)
	}
	if result == nil || aws.ToString(result.KeyId) != s.keyARN || result.SigningAlgorithm != s.algorithm {
		return nil, fmt.Errorf("KMS returned an unexpected signing key or algorithm")
	}
	if err := s.verify(digest, result.Signature); err != nil {
		return nil, fmt.Errorf("verify KMS signature: %w", err)
	}
	return result.Signature, nil
}

// verify checks the KMS signature against the public key loaded at start, so a
// wrong or tampered answer never ends up in a certificate. KMS returns ECDSA
// signatures DER encoded, which is also what the SSH library expects from a
// crypto.Signer.
func (s *kmsSigner) verify(digest, signature []byte) error {
	switch key := s.publicKey.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(key, s.hash, digest, signature)
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(key, digest, signature) {
			return errors.New("invalid ECDSA signature")
		}
		return nil
	default:
		return fmt.Errorf("unsupported public key type %T", s.publicKey)
	}
}

// NewKMS loads only the public key and delegates signing to AWS KMS. Aliases are
// resolved to the returned key ARN so an alias update cannot change the signing key.
// The key can be an RSA key or an ECDSA key on a NIST curve.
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
	spec, ok := kmsKeySpecs[result.KeySpec]
	if !ok {
		return nil, fmt.Errorf("KMS SSH CA requires an RSA or NIST P-256, P-384 or P-521 key, got %q", result.KeySpec)
	}
	if !slices.Contains(result.SigningAlgorithms, spec.algorithm) {
		return nil, fmt.Errorf("KMS key does not support %s", spec.algorithm)
	}
	publicKey, err := x509.ParsePKIXPublicKey(result.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("parse KMS public key: %w", err)
	}
	if !spec.matches(publicKey) {
		return nil, fmt.Errorf("KMS public key does not match its key spec %q", result.KeySpec)
	}
	ca, err := ssh.NewSignerFromSigner(&kmsSigner{
		ctx:       ctx,
		client:    client,
		keyARN:    keyARN,
		publicKey: publicKey,
		algorithm: spec.algorithm,
		hash:      spec.hash,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize KMS SSH signer: %w", err)
	}
	return NewFromSigner(ca)
}
