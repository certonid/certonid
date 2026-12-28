package sshca

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/certonid/certonid/utils"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

const (
	testSymmetricKey = "0123456789abcdef0123456789abcdef"
	testPassphrase   = "correct horse battery staple"
)

func newTestCAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return key
}

func plainCAPEM(key *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func passphraseCAPEM(t *testing.T, key *rsa.PrivateKey, passphrase string) []byte {
	t.Helper()
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, "test ca", []byte(passphrase))
	require.NoError(t, err)
	return pem.EncodeToMemory(block)
}

func writeCAFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, content, 0600))
	return path
}

func symmetricEncrypt(t *testing.T, data []byte) string {
	t.Helper()
	encrypted, err := utils.SymmetricEncrypt(data)
	require.NoError(t, err)
	return encrypted
}

// requireSignedBy issues a user certificate and checks it was signed by the CA key.
func requireSignedBy(t *testing.T, ca *rsa.PrivateKey) {
	t.Helper()
	certText, err := GenerateCertificate(&CertificateRequest{
		CertType:   "user",
		Username:   "alice",
		Key:        testPublicKey(t),
		ValidUntil: "10m",
	})
	require.NoError(t, err)
	cert := parseTestCert(t, certText)
	assert.NoError(t, (&ssh.CertChecker{}).CheckCert("alice", cert))
	caPublic, err := ssh.NewPublicKey(&ca.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, caPublic.Marshal(), cert.SignatureKey.Marshal())
}

// useEchoKMS points the AWS SDK at a fake KMS whose Decrypt returns the
// ciphertext unchanged. It records the region each request was signed for.
func useEchoKMS(t *testing.T) *[]string {
	t.Helper()
	regions := &[]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if op := r.Header.Get("X-Amz-Target"); op != "TrentService.Decrypt" {
			t.Errorf("unexpected operation %q", op)
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		// Authorization: AWS4-HMAC-SHA256 Credential=<key>/<date>/<region>/kms/aws4_request, ...
		if scope := strings.Split(r.Header.Get("Authorization"), "/"); len(scope) > 2 {
			*regions = append(*regions, scope[2])
		}
		var in struct{ CiphertextBlob []byte }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Error(err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		if err := json.NewEncoder(w).Encode(map[string]any{"KeyId": testAuthARN, "Plaintext": in.CiphertextBlob}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	t.Setenv("AWS_ENDPOINT_URL_KMS", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	return regions
}

func TestFileBackendWithPassphrase(t *testing.T) {
	resetConfig(t)
	t.Setenv("CERTONID_SYMMETRIC_KEY", testSymmetricKey)
	ca := newTestCAKey(t)
	viper.Set("ca.path", writeCAFile(t, passphraseCAPEM(t, ca, testPassphrase)))
	viper.Set("ca.passphrase.encryption", "symmetric")
	viper.Set("ca.passphrase.content", symmetricEncrypt(t, []byte(testPassphrase)))
	requireSignedBy(t, ca)

	viper.Set("ca.passphrase.content", symmetricEncrypt(t, []byte("wrong passphrase")))
	_, err := GenerateCertificate(&CertificateRequest{CertType: "user", Username: "alice", Key: testPublicKey(t), ValidUntil: "10m"})
	assert.ErrorContains(t, err, "Error to parse CA key")
}

func TestFileBackendWithSymmetricEncryptedCA(t *testing.T) {
	resetConfig(t)
	t.Setenv("CERTONID_SYMMETRIC_KEY", testSymmetricKey)
	ca := newTestCAKey(t)
	viper.Set("ca.path", writeCAFile(t, []byte(symmetricEncrypt(t, plainCAPEM(ca)))))
	viper.Set("ca.encrypted.encryption", "symmetric")
	viper.Set("ca.passphrase.content", symmetricEncrypt(t, nil))
	requireSignedBy(t, ca)
}

func TestFileBackendWithKMSEncryptedCAAndPassphrase(t *testing.T) {
	resetConfig(t)
	regions := useEchoKMS(t)
	ca := newTestCAKey(t)
	encryptedCA := base64.StdEncoding.EncodeToString(passphraseCAPEM(t, ca, testPassphrase))
	viper.Set("ca.path", writeCAFile(t, []byte(encryptedCA)))
	viper.Set("ca.encrypted.encryption", "aws_kms")
	viper.Set("ca.encrypted.region", "eu-west-1")
	viper.Set("ca.passphrase.encryption", "aws_kms")
	viper.Set("ca.passphrase.region", "eu-central-1")
	viper.Set("ca.passphrase.content", base64.StdEncoding.EncodeToString([]byte(testPassphrase)))
	requireSignedBy(t, ca)
	// Each secret is decrypted in its own configured region.
	assert.Equal(t, []string{"eu-west-1", "eu-central-1"}, *regions)
}

func TestFileBackendErrors(t *testing.T) {
	ca := newTestCAKey(t)
	tests := []struct {
		name   string
		config func(t *testing.T)
		want   string
	}{
		{
			name: "aws_s3 storage is not implemented",
			config: func(t *testing.T) {
				viper.Set("ca.storage", "aws_s3")
			},
			want: "aws_s3 storage backend is not yet implemented",
		},
		{
			name: "encrypted CA cannot be decrypted",
			config: func(t *testing.T) {
				viper.Set("ca.path", writeCAFile(t, plainCAPEM(ca)))
				viper.Set("ca.encrypted.encryption", "symmetric")
			},
			want: "Error to read CA file from storage",
		},
		{
			name: "passphrase is not encrypted with the symmetric key",
			config: func(t *testing.T) {
				viper.Set("ca.path", writeCAFile(t, plainCAPEM(ca)))
				viper.Set("ca.passphrase.content", "bm90IGVuY3J5cHRlZCBhdCBhbGwsIHNvcnJ5IQ==")
			},
			want: "Error to decrypt passphrase for CA key",
		},
		{
			name: "KMS passphrase cannot be decrypted",
			config: func(t *testing.T) {
				viper.Set("ca.path", writeCAFile(t, plainCAPEM(ca)))
				viper.Set("ca.passphrase.encryption", "aws_kms")
				viper.Set("ca.passphrase.content", "not base64!")
			},
			want: "Error to decrypt passphrase for CA key",
		},
		{
			name: "CA file is not a private key",
			config: func(t *testing.T) {
				viper.Set("ca.path", writeCAFile(t, []byte("not a key")))
				viper.Set("ca.passphrase.content", symmetricEncrypt(t, nil))
			},
			want: "Error to parse CA key",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetConfig(t)
			t.Setenv("CERTONID_SYMMETRIC_KEY", testSymmetricKey)
			tt.config(t)
			_, err := GenerateCertificate(&CertificateRequest{CertType: "user", Username: "alice", Key: testPublicKey(t), ValidUntil: "10m"})
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func TestFileBackendWithoutSymmetricKey(t *testing.T) {
	resetConfig(t)
	// Register the restore of the original value, then drop the variable.
	t.Setenv("CERTONID_SYMMETRIC_KEY", testSymmetricKey)
	encrypted := symmetricEncrypt(t, nil)
	require.NoError(t, os.Unsetenv("CERTONID_SYMMETRIC_KEY"))
	viper.Set("ca.path", writeCAFile(t, plainCAPEM(newTestCAKey(t))))
	viper.Set("ca.passphrase.content", encrypted)
	_, err := GenerateCertificate(&CertificateRequest{CertType: "user", Username: "alice", Key: testPublicKey(t), ValidUntil: "10m"})
	assert.ErrorContains(t, err, "CERTONID_SYMMETRIC_KEY not set")
}

func TestInvalidRequestTTL(t *testing.T) {
	resetConfig(t)
	viper.Set("ca.path", missingCAPath)
	for _, ttl := range []string{"", "tomorrow", "10"} {
		_, err := GenerateCertificate(&CertificateRequest{CertType: "user", Username: "alice", ValidUntil: ttl})
		assert.ErrorContains(t, err, "Invalid ValidUntil value", "ttl %q", ttl)
	}
}
