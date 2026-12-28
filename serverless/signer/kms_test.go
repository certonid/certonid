package signer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

const testKeyARN = "arn:aws:kms:us-east-2:123456789012:key/test"

// mockHashes maps a KMS signing algorithm to the digest the mock signs.
var mockHashes = map[types.SigningAlgorithmSpec]crypto.Hash{
	types.SigningAlgorithmSpecRsassaPkcs1V15Sha512: crypto.SHA512,
	types.SigningAlgorithmSpecEcdsaSha256:          crypto.SHA256,
	types.SigningAlgorithmSpecEcdsaSha384:          crypto.SHA384,
	types.SigningAlgorithmSpecEcdsaSha512:          crypto.SHA512,
}

type mockKMS struct {
	// key signs like KMS does: PKCS#1 v1.5 for RSA, DER encoded for ECDSA.
	key        crypto.Signer
	publicKey  *kms.GetPublicKeyOutput
	getError   error
	signResult *kms.SignOutput
	getInput   *kms.GetPublicKeyInput
	signInput  *kms.SignInput
}

func (m *mockKMS) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	m.getInput = in
	return m.publicKey, m.getError
}

func (m *mockKMS) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	m.signInput = in
	if m.key == nil {
		return m.signResult, nil
	}
	signature, err := m.key.Sign(rand.Reader, in.Message, mockHashes[in.SigningAlgorithm])
	return &kms.SignOutput{
		KeyId:            in.KeyId,
		SigningAlgorithm: in.SigningAlgorithm,
		Signature:        signature,
	}, err
}

func newMockKMS(t *testing.T, key crypto.Signer, spec types.KeySpec, algorithms ...types.SigningAlgorithmSpec) *mockKMS {
	t.Helper()
	publicKey, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)

	return &mockKMS{
		key: key,
		publicKey: &kms.GetPublicKeyOutput{
			KeyId:             aws.String(testKeyARN),
			PublicKey:         publicKey,
			KeySpec:           spec,
			KeyUsage:          types.KeyUsageTypeSignVerify,
			SigningAlgorithms: algorithms,
		},
	}
}

func newTestKMS(t *testing.T) *mockKMS {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return newMockKMS(t, key, types.KeySpecRsa2048, types.SigningAlgorithmSpecRsassaPkcs1V15Sha512)
}

func newTestECDSAKMS(t *testing.T, curve elliptic.Curve, spec types.KeySpec, algorithm types.SigningAlgorithmSpec) *mockKMS {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return newMockKMS(t, key, spec, algorithm)
}

// rsaKMSSigner returns the signer NewKMS builds for an RSA key.
func rsaKMSSigner(client KMSSigningAPI, publicKey crypto.PublicKey) *kmsSigner {
	return &kmsSigner{
		ctx:       context.Background(),
		client:    client,
		keyARN:    testKeyARN,
		publicKey: publicKey,
		algorithm: types.SigningAlgorithmSpecRsassaPkcs1V15Sha512,
		hash:      crypto.SHA512,
	}
}

// p256KMSSigner returns the signer NewKMS builds for a P-256 key.
func p256KMSSigner(client KMSSigningAPI, publicKey crypto.PublicKey) *kmsSigner {
	return &kmsSigner{
		ctx:       context.Background(),
		client:    client,
		keyARN:    testKeyARN,
		publicKey: publicKey,
		algorithm: types.SigningAlgorithmSpecEcdsaSha256,
		hash:      crypto.SHA256,
	}
}

func signTestKMSCert(t *testing.T, signer *KeySigner, certType string) *ssh.Certificate {
	t.Helper()
	userKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	publicKey, err := ssh.NewPublicKey(userKey)
	require.NoError(t, err)

	encoded, err := signer.SignKey(&SignRequest{
		CertType:   certType,
		Username:   "alice@example.com",
		Hostnames:  "example.com",
		Key:        string(ssh.MarshalAuthorizedKey(publicKey)),
		ValidUntil: time.Now().Add(30 * time.Minute).Truncate(time.Second),
	})
	require.NoError(t, err)
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(encoded))
	require.NoError(t, err)
	cert, ok := parsed.(*ssh.Certificate)
	require.True(t, ok)
	return cert
}

func TestKMSCertificate(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.Set("certificates.user.max_valid_until", "1h")

	client := newTestKMS(t)
	signer, err := NewKMS(context.Background(), client, "alias/ssh-ca")
	require.NoError(t, err)
	cert := signTestKMSCert(t, signer, "user")

	require.NotNil(t, client.getInput)
	assert.Equal(t, "alias/ssh-ca", aws.ToString(client.getInput.KeyId))
	require.NotNil(t, client.signInput)
	assert.Equal(t, testKeyARN, aws.ToString(client.signInput.KeyId))
	assert.Equal(t, types.MessageTypeDigest, client.signInput.MessageType)
	assert.Equal(t, types.SigningAlgorithmSpecRsassaPkcs1V15Sha512, client.signInput.SigningAlgorithm)
	assert.Len(t, client.signInput.Message, crypto.SHA512.Size())

	caPublicKey, err := ssh.NewPublicKey(client.key.Public())
	require.NoError(t, err)
	assert.Equal(t, caPublicKey.Marshal(), cert.SignatureKey.Marshal())
	assert.Equal(t, uint32(ssh.UserCert), cert.CertType)
	assert.Equal(t, ssh.KeyAlgoRSASHA512, cert.Signature.Format)

	checker := ssh.CertChecker{}
	assert.NoError(t, checker.CheckCert("alice@example.com", cert))
	assert.Error(t, checker.CheckCert("mallory", cert))
}

// Each NIST curve signs with its own KMS algorithm and SSH signature format.
func TestKMSECDSACertificate(t *testing.T) {
	tests := []struct {
		name      string
		curve     elliptic.Curve
		spec      types.KeySpec
		algorithm types.SigningAlgorithmSpec
		hash      crypto.Hash
		format    string
	}{
		{"P-256", elliptic.P256(), types.KeySpecEccNistP256, types.SigningAlgorithmSpecEcdsaSha256, crypto.SHA256, ssh.KeyAlgoECDSA256},
		{"P-384", elliptic.P384(), types.KeySpecEccNistP384, types.SigningAlgorithmSpecEcdsaSha384, crypto.SHA384, ssh.KeyAlgoECDSA384},
		{"P-521", elliptic.P521(), types.KeySpecEccNistP521, types.SigningAlgorithmSpecEcdsaSha512, crypto.SHA512, ssh.KeyAlgoECDSA521},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)

			client := newTestECDSAKMS(t, tt.curve, tt.spec, tt.algorithm)
			signer, err := NewKMS(context.Background(), client, "alias/ssh-ca")
			require.NoError(t, err)
			caPublicKey, err := ssh.NewPublicKey(client.key.Public())
			require.NoError(t, err)

			for _, certType := range []string{"user", "host"} {
				cert := signTestKMSCert(t, signer, certType)

				require.NotNil(t, client.signInput)
				assert.Equal(t, testKeyARN, aws.ToString(client.signInput.KeyId))
				assert.Equal(t, types.MessageTypeDigest, client.signInput.MessageType)
				assert.Equal(t, tt.algorithm, client.signInput.SigningAlgorithm)
				assert.Len(t, client.signInput.Message, tt.hash.Size())

				assert.Equal(t, caPublicKey.Marshal(), cert.SignatureKey.Marshal())
				assert.Equal(t, tt.format, cert.Signature.Format)

				principal := "alice@example.com"
				if certType == "host" {
					principal = "example.com"
				}
				checker := ssh.CertChecker{}
				assert.NoError(t, checker.CheckCert(principal, cert))
				assert.Error(t, checker.CheckCert("mallory", cert))
			}
		})
	}
}

func TestKMSPublicKeyValidation(t *testing.T) {
	rsaClient := newTestKMS(t)
	ecdsaClient := newTestECDSAKMS(t, elliptic.P256(), types.KeySpecEccNistP256, types.SigningAlgorithmSpecEcdsaSha256)
	ed25519Key, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ed25519DER, err := x509.MarshalPKIXPublicKey(ed25519Key)
	require.NoError(t, err)
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p384DER, err := x509.MarshalPKIXPublicKey(&p384Key.PublicKey)
	require.NoError(t, err)

	tests := []struct {
		name   string
		base   *mockKMS
		change func(*kms.GetPublicKeyOutput)
	}{
		{"missing ARN", rsaClient, func(key *kms.GetPublicKeyOutput) { key.KeyId = nil }},
		{"alias returned", rsaClient, func(key *kms.GetPublicKeyOutput) { key.KeyId = aws.String("alias/ca") }},
		{"wrong usage", rsaClient, func(key *kms.GetPublicKeyOutput) { key.KeyUsage = types.KeyUsageTypeEncryptDecrypt }},
		{"RSA key with ECDSA spec", rsaClient, func(key *kms.GetPublicKeyOutput) {
			key.KeySpec = types.KeySpecEccNistP256
			key.SigningAlgorithms = []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecEcdsaSha256}
		}},
		{"wrong size", rsaClient, func(key *kms.GetPublicKeyOutput) { key.KeySpec = types.KeySpecRsa3072 }},
		{"missing algorithm", rsaClient, func(key *kms.GetPublicKeyOutput) { key.SigningAlgorithms = nil }},
		{"RSA key without PKCS#1 SHA-512", rsaClient, func(key *kms.GetPublicKeyOutput) {
			key.SigningAlgorithms = []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecRsassaPssSha512, types.SigningAlgorithmSpecRsassaPkcs1V15Sha256}
		}},
		{"bad DER", rsaClient, func(key *kms.GetPublicKeyOutput) { key.PublicKey = []byte("bad") }},
		{"non-RSA DER", rsaClient, func(key *kms.GetPublicKeyOutput) { key.PublicKey = ed25519DER }},
		{"unsupported curve", ecdsaClient, func(key *kms.GetPublicKeyOutput) { key.KeySpec = types.KeySpecEccSecgP256k1 }},
		{"symmetric key", ecdsaClient, func(key *kms.GetPublicKeyOutput) { key.KeySpec = types.KeySpecSymmetricDefault }},
		{"curve does not match spec", ecdsaClient, func(key *kms.GetPublicKeyOutput) { key.PublicKey = p384DER }},
		{"ECDSA key with RSA spec", ecdsaClient, func(key *kms.GetPublicKeyOutput) {
			key.KeySpec = types.KeySpecRsa2048
			key.SigningAlgorithms = []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecRsassaPkcs1V15Sha512}
		}},
		{"ECDSA key without its algorithm", ecdsaClient, func(key *kms.GetPublicKeyOutput) {
			key.SigningAlgorithms = []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecEcdsaSha384}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The unchanged answer is accepted, so the error comes from the change.
			_, err := NewKMS(context.Background(), &mockKMS{publicKey: tt.base.publicKey}, testKeyARN)
			require.NoError(t, err)

			result := *tt.base.publicKey
			tt.change(&result)
			_, err = NewKMS(context.Background(), &mockKMS{publicKey: &result}, testKeyARN)
			assert.Error(t, err)
		})
	}
}

func TestKMSGetPublicKeyError(t *testing.T) {
	expected := errors.New("access denied")
	_, err := NewKMS(context.Background(), &mockKMS{getError: expected}, testKeyARN)
	assert.ErrorIs(t, err, expected)

	_, err = NewKMS(context.Background(), &mockKMS{}, testKeyARN)
	assert.Error(t, err)

	_, err = NewKMS(context.Background(), &mockKMS{}, "")
	assert.ErrorContains(t, err, "key_id is required")
}

func TestKMSSignValidation(t *testing.T) {
	rsaClient := newTestKMS(t)
	ecdsaClient := newTestECDSAKMS(t, elliptic.P256(), types.KeySpecEccNistP256, types.SigningAlgorithmSpecEcdsaSha256)

	tests := []struct {
		name   string
		signer *kmsSigner
		digest []byte
		opts   crypto.SignerOpts
	}{
		{"RSA nil opts", rsaKMSSigner(rsaClient, rsaClient.key.Public()), make([]byte, 64), nil},
		{"RSA SHA256", rsaKMSSigner(rsaClient, rsaClient.key.Public()), make([]byte, 32), crypto.SHA256},
		{"RSA short digest", rsaKMSSigner(rsaClient, rsaClient.key.Public()), make([]byte, 63), crypto.SHA512},
		{"RSA PSS", rsaKMSSigner(rsaClient, rsaClient.key.Public()), make([]byte, 64), &rsa.PSSOptions{Hash: crypto.SHA512}},
		{"ECDSA nil opts", p256KMSSigner(ecdsaClient, ecdsaClient.key.Public()), make([]byte, 32), nil},
		{"ECDSA wrong hash", p256KMSSigner(ecdsaClient, ecdsaClient.key.Public()), make([]byte, 64), crypto.SHA512},
		{"ECDSA short digest", p256KMSSigner(ecdsaClient, ecdsaClient.key.Public()), make([]byte, 31), crypto.SHA256},
		{"ECDSA unhashed message", p256KMSSigner(ecdsaClient, ecdsaClient.key.Public()), []byte("message"), crypto.Hash(0)},
		{"signer without key type", &kmsSigner{}, make([]byte, 64), crypto.SHA512},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.signer.Sign(rand.Reader, tt.digest, tt.opts)
			assert.Error(t, err)
			// A rejected request never reaches KMS.
			assert.Nil(t, rsaClient.signInput)
			assert.Nil(t, ecdsaClient.signInput)
		})
	}
}

func TestKMSSignResponseValidation(t *testing.T) {
	client := newTestKMS(t)
	tests := []struct {
		name   string
		result *kms.SignOutput
		want   string
	}{
		{name: "nil response", want: "unexpected signing key or algorithm"},
		{name: "empty signature", result: &kms.SignOutput{
			KeyId:            aws.String(testKeyARN),
			SigningAlgorithm: types.SigningAlgorithmSpecRsassaPkcs1V15Sha512,
		}, want: "verify KMS signature"},
		{name: "wrong key", result: &kms.SignOutput{KeyId: aws.String("other")}, want: "unexpected signing key or algorithm"},
		{name: "wrong algorithm", result: &kms.SignOutput{
			KeyId:            aws.String(testKeyARN),
			SigningAlgorithm: types.SigningAlgorithmSpecRsassaPkcs1V15Sha256,
		}, want: "unexpected signing key or algorithm"},
		{name: "invalid signature", result: &kms.SignOutput{
			KeyId:            aws.String(testKeyARN),
			SigningAlgorithm: types.SigningAlgorithmSpecRsassaPkcs1V15Sha512,
			Signature:        []byte("bad"),
		}, want: "verify KMS signature"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer := rsaKMSSigner(&mockKMS{signResult: tt.result}, client.key.Public())
			_, err := signer.Sign(rand.Reader, make([]byte, 64), crypto.SHA512)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func TestKMSECDSASignResponseValidation(t *testing.T) {
	client := newTestECDSAKMS(t, elliptic.P256(), types.KeySpecEccNistP256, types.SigningAlgorithmSpecEcdsaSha256)
	digest := make([]byte, crypto.SHA256.Size())
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	foreign, err := ecdsa.SignASN1(rand.Reader, otherKey, digest)
	require.NoError(t, err)
	valid, err := client.key.Sign(rand.Reader, digest, crypto.SHA256)
	require.NoError(t, err)

	tests := []struct {
		name   string
		result *kms.SignOutput
		want   string
	}{
		{name: "nil response", want: "unexpected signing key or algorithm"},
		{name: "wrong key", result: &kms.SignOutput{
			KeyId:            aws.String("other"),
			SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha256,
			Signature:        valid,
		}, want: "unexpected signing key or algorithm"},
		{name: "wrong algorithm", result: &kms.SignOutput{
			KeyId:            aws.String(testKeyARN),
			SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha384,
			Signature:        valid,
		}, want: "unexpected signing key or algorithm"},
		{name: "empty signature", result: &kms.SignOutput{
			KeyId:            aws.String(testKeyARN),
			SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha256,
		}, want: "verify KMS signature"},
		{name: "signature is not DER", result: &kms.SignOutput{
			KeyId:            aws.String(testKeyARN),
			SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha256,
			Signature:        make([]byte, 64),
		}, want: "verify KMS signature"},
		{name: "signature of another key", result: &kms.SignOutput{
			KeyId:            aws.String(testKeyARN),
			SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha256,
			Signature:        foreign,
		}, want: "verify KMS signature"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer := p256KMSSigner(&mockKMS{signResult: tt.result}, client.key.Public())
			_, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
			assert.ErrorContains(t, err, tt.want)
		})
	}

	// The same signer accepts the signature of its own key.
	signer := p256KMSSigner(&mockKMS{signResult: &kms.SignOutput{
		KeyId:            aws.String(testKeyARN),
		SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha256,
		Signature:        valid,
	}}, client.key.Public())
	signature, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
	require.NoError(t, err)
	assert.Equal(t, valid, signature)
}
