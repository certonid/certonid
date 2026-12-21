package signer

import (
	"context"
	"crypto"
	"crypto/ed25519"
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

type mockKMS struct {
	key        *rsa.PrivateKey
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
	signature, err := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA512, in.Message)
	return &kms.SignOutput{
		KeyId:            in.KeyId,
		SigningAlgorithm: in.SigningAlgorithm,
		Signature:        signature,
	}, err
}

func newTestKMS(t *testing.T) *mockKMS {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)

	return &mockKMS{
		key: key,
		publicKey: &kms.GetPublicKeyOutput{
			KeyId:             aws.String(testKeyARN),
			PublicKey:         publicKey,
			KeySpec:           types.KeySpecRsa2048,
			KeyUsage:          types.KeyUsageTypeSignVerify,
			SigningAlgorithms: []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecRsassaPkcs1V15Sha512},
		},
	}
}

func TestKMSCertificate(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.Set("certificates.user.max_valid_until", "1h")

	client := newTestKMS(t)
	signer, err := NewKMS(context.Background(), client, "alias/ssh-ca")
	require.NoError(t, err)
	userKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	publicKey, err := ssh.NewPublicKey(userKey)
	require.NoError(t, err)
	expires := time.Now().Add(30 * time.Minute).Truncate(time.Second)

	encoded, err := signer.SignKey(&SignRequest{
		CertType:   "user",
		Username:   "alice@example.com",
		Key:        string(ssh.MarshalAuthorizedKey(publicKey)),
		ValidUntil: expires,
	})
	require.NoError(t, err)
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(encoded))
	require.NoError(t, err)
	cert, ok := parsed.(*ssh.Certificate)
	require.True(t, ok)

	require.NotNil(t, client.getInput)
	assert.Equal(t, "alias/ssh-ca", aws.ToString(client.getInput.KeyId))
	require.NotNil(t, client.signInput)
	assert.Equal(t, testKeyARN, aws.ToString(client.signInput.KeyId))
	assert.Equal(t, types.MessageTypeDigest, client.signInput.MessageType)
	assert.Equal(t, types.SigningAlgorithmSpecRsassaPkcs1V15Sha512, client.signInput.SigningAlgorithm)
	assert.Len(t, client.signInput.Message, crypto.SHA512.Size())

	caPublicKey, err := ssh.NewPublicKey(&client.key.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, caPublicKey.Marshal(), cert.SignatureKey.Marshal())
	assert.Equal(t, uint32(ssh.UserCert), cert.CertType)
	assert.Equal(t, ssh.SigAlgoRSASHA2512, cert.Signature.Format)

	checker := ssh.CertChecker{}
	assert.NoError(t, checker.CheckCert("alice@example.com", cert))
	assert.Error(t, checker.CheckCert("mallory", cert))
}

func TestKMSPublicKeyValidation(t *testing.T) {
	client := newTestKMS(t)
	nonRSAKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	nonRSADER, err := x509.MarshalPKIXPublicKey(nonRSAKey)
	require.NoError(t, err)

	tests := []struct {
		name   string
		change func(*kms.GetPublicKeyOutput)
	}{
		{"missing ARN", func(key *kms.GetPublicKeyOutput) { key.KeyId = nil }},
		{"alias returned", func(key *kms.GetPublicKeyOutput) { key.KeyId = aws.String("alias/ca") }},
		{"wrong usage", func(key *kms.GetPublicKeyOutput) { key.KeyUsage = types.KeyUsageTypeEncryptDecrypt }},
		{"wrong spec", func(key *kms.GetPublicKeyOutput) { key.KeySpec = types.KeySpecEccNistP256 }},
		{"wrong size", func(key *kms.GetPublicKeyOutput) { key.KeySpec = types.KeySpecRsa3072 }},
		{"missing algorithm", func(key *kms.GetPublicKeyOutput) { key.SigningAlgorithms = nil }},
		{"bad DER", func(key *kms.GetPublicKeyOutput) { key.PublicKey = []byte("bad") }},
		{"non-RSA DER", func(key *kms.GetPublicKeyOutput) { key.PublicKey = nonRSADER }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := *client.publicKey
			tt.change(&result)
			_, err := NewKMS(context.Background(), &mockKMS{publicKey: &result}, testKeyARN)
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
	tests := []struct {
		name   string
		digest []byte
		opts   crypto.SignerOpts
	}{
		{"nil opts", make([]byte, 64), nil},
		{"SHA256", make([]byte, 32), crypto.SHA256},
		{"short digest", make([]byte, 63), crypto.SHA512},
		{"PSS", make([]byte, 64), &rsa.PSSOptions{Hash: crypto.SHA512}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer := &kmsSigner{}
			_, err := signer.Sign(rand.Reader, tt.digest, tt.opts)
			assert.Error(t, err)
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
			signer := &kmsSigner{
				ctx:       context.Background(),
				keyARN:    testKeyARN,
				publicKey: &client.key.PublicKey,
				client:    &mockKMS{signResult: tt.result},
			}
			_, err := signer.Sign(rand.Reader, make([]byte, 64), crypto.SHA512)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}
