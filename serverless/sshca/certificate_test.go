package sshca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/certonid/certonid/utils"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func resetConfig(t *testing.T) {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.Set("certificates.user.max_valid_until", "1h")
}

func TestFileBackendRegression(t *testing.T) {
	resetConfig(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ca := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, ca, 0600))
	t.Setenv("CERTONID_SYMMETRIC_KEY", "0123456789abcdef0123456789abcdef")
	encrypted, err := utils.SymmetricEncrypt(nil)
	require.NoError(t, err)
	viper.Set("ca.storage", "file")
	viper.Set("ca.path", path)
	viper.Set("ca.passphrase.content", encrypted)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	cert, err := GenerateCertificate(&CertificateRequest{
		CertType:   "user",
		Username:   "alice",
		Key:        string(ssh.MarshalAuthorizedKey(sshPub)),
		ValidUntil: "10m",
	})
	require.NoError(t, err)
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cert))
	require.NoError(t, err)
	assert.NoError(t, (&ssh.CertChecker{}).CheckCert("alice", parsed.(*ssh.Certificate)))
}

func TestKMSBackendWithKMSAuth(t *testing.T) {
	resetConfig(t)
	client := newTestKMSServer(t)
	t.Setenv("AWS_ENDPOINT_URL_KMS", client.server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	viper.Set("ca.storage", "aws_kms")
	viper.Set("ca.kms.key_id", testCAARN)
	viper.Set("ca.kms.region", "us-east-2")
	// These settings would fail if the KMS backend touched the legacy CA path.
	viper.Set("ca.path", "/must/not/be/read")
	viper.Set("ca.passphrase.content", "invalid")
	viper.Set("kmsauth.key_id", testAuthARN)
	viper.Set("kmsauth.service_id", "ssh")
	viper.Set("kmsauth.region", "us-east-2")
	viper.Set("kmsauth.max_valid_until", "1h")
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	req := &CertificateRequest{
		CertType:     "user",
		Username:     "alice@example.com",
		Key:          string(ssh.MarshalAuthorizedKey(sshPub)),
		ValidUntil:   "2h",
		KMSAuthToken: base64.StdEncoding.EncodeToString([]byte("token")),
	}
	certText, err := GenerateCertificateWithContext(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, []string{"Decrypt", "GetPublicKey", "Sign"}, client.operations)
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certText))
	require.NoError(t, err)
	cert, ok := parsed.(*ssh.Certificate)
	require.True(t, ok)
	assert.NoError(t, (&ssh.CertChecker{}).CheckCert(req.Username, cert))
	assert.LessOrEqual(t, int64(cert.ValidBefore), time.Now().Add(time.Hour).Unix())
	client.operations = nil
	req.Username = "mallory@example.com"
	_, err = GenerateCertificateWithContext(context.Background(), req)
	assert.ErrorContains(t, err, "context mismatch")
	assert.Equal(t, []string{"Decrypt"}, client.operations)
	// The token must also have been encrypted under the configured auth key.
	client.operations = nil
	req.Username = "alice@example.com"
	viper.Set("kmsauth.key_id", "other-key")
	_, err = GenerateCertificateWithContext(context.Background(), req)
	assert.ErrorContains(t, err, "Invalid KMS key")
	assert.Equal(t, []string{"Decrypt"}, client.operations)
}

func TestCAConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		config map[string]any
		want   string
	}{
		{
			name:   "region without CA key",
			config: map[string]any{"ca.storage": "aws_kms", "ca.kms.region": "us-east-2"},
			want:   "ca.kms.key_id is required",
		},
		{
			name:   "KMS block with file backend",
			config: map[string]any{"ca.storage": "file", "ca.kms": map[string]any{}},
			want:   "ca.kms requires ca.storage=aws_kms",
		},
		{
			name:   "KMS settings with default backend",
			config: map[string]any{"ca.kms.key_id": "ca"},
			want:   "ca.kms requires ca.storage=aws_kms",
		},
		{
			// Upstream treats any other storage value as the file backend.
			name:   "unknown storage keeps file backend",
			config: map[string]any{"ca.storage": "local", "ca.path": "/must/not/exist/ca.pem"},
			want:   "Error to read CA file",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetConfig(t)
			viper.SetDefault("ca.storage", "file")
			for key, value := range tt.config {
				viper.Set(key, value)
			}
			_, err := GenerateCertificate(&CertificateRequest{
				CertType:   "user",
				Username:   "alice",
				ValidUntil: "1h",
			})
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

// The KMS backend only replaces the CA key. KMSAuth stays conditional, as with a file CA.
func TestKMSBackendKeepsConditionalKMSAuth(t *testing.T) {
	resetConfig(t)
	client := newTestKMSServer(t)
	t.Setenv("AWS_ENDPOINT_URL_KMS", client.server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	viper.Set("ca.storage", "aws_kms")
	viper.Set("ca.kms.key_id", testCAARN)
	viper.Set("ca.kms.region", "us-east-2")
	viper.Set("certificates.host.max_valid_until", "1h")
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	key := string(ssh.MarshalAuthorizedKey(sshPub))

	certText, err := GenerateCertificate(&CertificateRequest{CertType: "user", Username: "alice", Key: key, ValidUntil: "10m"})
	require.NoError(t, err)
	assert.Equal(t, []string{"GetPublicKey", "Sign"}, client.operations)
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certText))
	require.NoError(t, err)
	assert.NoError(t, (&ssh.CertChecker{}).CheckCert("alice", parsed.(*ssh.Certificate)))

	// With KMSAuth configured, a missing token is rejected before any CA call.
	client.operations = nil
	viper.Set("kmsauth.key_id", testAuthARN)
	viper.Set("kmsauth.service_id", "ssh")
	viper.Set("kmsauth.region", "us-east-2")
	_, err = GenerateCertificate(&CertificateRequest{CertType: "user", Username: "alice", Key: key, ValidUntil: "10m"})
	assert.ErrorContains(t, err, "KMSAuth token")
	assert.Empty(t, client.operations)

	// Host requests still skip KMSAuth, as upstream does.
	certText, err = GenerateCertificate(&CertificateRequest{CertType: "host", Hostnames: "example.com", Key: key, ValidUntil: "10m"})
	require.NoError(t, err)
	parsed, _, _, _, err = ssh.ParseAuthorizedKey([]byte(certText))
	require.NoError(t, err)
	assert.Equal(t, uint32(ssh.HostCert), parsed.(*ssh.Certificate).CertType)
}

// An ECDSA KMS key works as CA end to end, with and without KMSAuth.
func TestKMSBackendWithECDSAKey(t *testing.T) {
	tests := []struct {
		name      string
		curve     elliptic.Curve
		keySpec   string
		algorithm string
		hash      crypto.Hash
		format    string
	}{
		{"P-256", elliptic.P256(), "ECC_NIST_P256", "ECDSA_SHA_256", crypto.SHA256, ssh.KeyAlgoECDSA256},
		{"P-384", elliptic.P384(), "ECC_NIST_P384", "ECDSA_SHA_384", crypto.SHA384, ssh.KeyAlgoECDSA384},
		{"P-521", elliptic.P521(), "ECC_NIST_P521", "ECDSA_SHA_512", crypto.SHA512, ssh.KeyAlgoECDSA521},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetConfig(t)
			caKey, err := ecdsa.GenerateKey(tt.curve, rand.Reader)
			require.NoError(t, err)
			client := useKMSServerAsCA(t, newTestKMSServerWithCA(t, caKey, tt.keySpec, tt.algorithm, tt.hash))
			viper.Set("certificates.host.max_valid_until", "1h")
			caPublic, err := ssh.NewPublicKey(&caKey.PublicKey)
			require.NoError(t, err)

			certText, err := GenerateCertificate(&CertificateRequest{CertType: "host", Hostnames: "example.com", Key: testPublicKey(t), ValidUntil: "10m"})
			require.NoError(t, err)
			assert.Equal(t, []string{"GetPublicKey", "Sign"}, client.operations)
			host := parseTestCert(t, certText)
			assert.Equal(t, uint32(ssh.HostCert), host.CertType)
			assert.Equal(t, tt.format, host.Signature.Format)
			assert.Equal(t, caPublic.Marshal(), host.SignatureKey.Marshal())
			assert.NoError(t, (&ssh.CertChecker{}).CheckCert("example.com", host))

			// KMSAuth is checked first, then the same ECDSA key signs the user certificate.
			client.operations = nil
			viper.Set("kmsauth.key_id", testAuthARN)
			viper.Set("kmsauth.service_id", "ssh")
			viper.Set("kmsauth.region", "us-east-2")
			viper.Set("kmsauth.max_valid_until", "1h")
			req := &CertificateRequest{CertType: "user", Username: "alice@example.com", Key: testPublicKey(t), ValidUntil: "10m"}
			_, err = GenerateCertificate(req)
			assert.ErrorContains(t, err, "KMSAuth token")
			assert.Empty(t, client.operations)

			req.KMSAuthToken = testKMSAuthToken
			certText, err = GenerateCertificate(req)
			require.NoError(t, err)
			assert.Equal(t, []string{"Decrypt", "GetPublicKey", "Sign"}, client.operations)
			user := parseTestCert(t, certText)
			assert.Equal(t, tt.format, user.Signature.Format)
			assert.NoError(t, (&ssh.CertChecker{}).CheckCert("alice@example.com", user))
		})
	}
}

// A KMS key that cannot sign SSH certificates is rejected before anything is signed.
func TestKMSBackendRejectsUnsupportedKey(t *testing.T) {
	resetConfig(t)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	// secp256k1 is a KMS key spec that SSH has no signature algorithm for.
	client := useKMSServerAsCA(t, newTestKMSServerWithCA(t, caKey, "ECC_SECG_P256K1", "ECDSA_SHA_256", crypto.SHA256))

	_, err = GenerateCertificate(&CertificateRequest{CertType: "user", Username: "alice", Key: testPublicKey(t), ValidUntil: "10m"})
	assert.ErrorContains(t, err, "Error to initialize KMS CA")
	assert.ErrorContains(t, err, "ECC_SECG_P256K1")
	assert.Equal(t, []string{"GetPublicKey"}, client.operations)
}
