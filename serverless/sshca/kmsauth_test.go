package sshca

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/certonid/certonid/utils"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// A CA path that cannot be read: reaching it proves the request got past KMSAuth.
const (
	missingCAPath = "/must/not/exist/ca.pem"
	caReadError   = "Error to read CA file"
)

var testKMSAuthToken = base64.StdEncoding.EncodeToString([]byte("token"))

// useTestKMSCA points the AWS SDK at a fake KMS and selects it as the CA backend.
func useTestKMSCA(t *testing.T) *testKMSServer {
	t.Helper()
	return useKMSServerAsCA(t, newTestKMSServer(t))
}

func useKMSServerAsCA(t *testing.T, client *testKMSServer) *testKMSServer {
	t.Helper()
	t.Setenv("AWS_ENDPOINT_URL_KMS", client.server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	viper.Set("ca.storage", "aws_kms")
	viper.Set("ca.kms.key_id", testCAARN)
	viper.Set("ca.kms.region", "us-east-2")
	return client
}

func testPublicKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	return string(ssh.MarshalAuthorizedKey(sshPub))
}

func parseTestCert(t *testing.T, text string) *ssh.Certificate {
	t.Helper()
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	require.NoError(t, err)
	cert, ok := parsed.(*ssh.Certificate)
	require.True(t, ok)
	return cert
}

// kmsauth.region is optional, so leaving it out must not turn KMSAuth off.
func TestKMSAuthEnforcedWithoutRegion(t *testing.T) {
	resetConfig(t)
	client := useTestKMSCA(t)
	// The KMSAuth client falls back to the AWS SDK default region.
	t.Setenv("AWS_REGION", "us-east-2")
	viper.Set("kmsauth.key_id", testAuthARN)
	viper.Set("kmsauth.service_id", "ssh")
	viper.Set("kmsauth.max_valid_until", "1h")
	req := &CertificateRequest{
		CertType:   "user",
		Username:   "alice@example.com",
		Key:        testPublicKey(t),
		ValidUntil: "10m",
	}

	_, err := GenerateCertificate(req)
	assert.ErrorContains(t, err, "KMSAuth token")
	assert.Empty(t, client.operations)

	req.KMSAuthToken = testKMSAuthToken
	certText, err := GenerateCertificate(req)
	require.NoError(t, err)
	assert.Equal(t, []string{"Decrypt", "GetPublicKey", "Sign"}, client.operations)
	assert.NoError(t, (&ssh.CertChecker{}).CheckCert(req.Username, parseTestCert(t, certText)))

	// The token is still bound to the requesting user.
	client.operations = nil
	req.Username = "mallory@example.com"
	_, err = GenerateCertificate(req)
	assert.ErrorContains(t, err, "context mismatch")
	assert.Equal(t, []string{"Decrypt"}, client.operations)
}

func TestKMSAuthConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		config map[string]any
		want   string
	}{
		{
			name:   "key and service without region",
			config: map[string]any{"kmsauth.key_id": testAuthARN, "kmsauth.service_id": "ssh"},
			want:   "KMSAuth token",
		},
		{
			name:   "key, service and region",
			config: map[string]any{"kmsauth.key_id": testAuthARN, "kmsauth.service_id": "ssh", "kmsauth.region": "us-east-2"},
			want:   "KMSAuth token",
		},
		{
			name:   "key without service",
			config: map[string]any{"kmsauth.key_id": testAuthARN, "kmsauth.region": "us-east-2"},
			want:   "kmsauth.service_id is required",
		},
		{
			name:   "service without key",
			config: map[string]any{"kmsauth.service_id": "ssh", "kmsauth.region": "us-east-2"},
			want:   "kmsauth.key_id is required",
		},
		{
			name:   "empty key",
			config: map[string]any{"kmsauth.key_id": "", "kmsauth.service_id": "ssh"},
			want:   "kmsauth.key_id is required",
		},
		{
			name:   "blank service",
			config: map[string]any{"kmsauth.key_id": testAuthARN, "kmsauth.service_id": "  "},
			want:   "kmsauth.service_id is required",
		},
		{
			name:   "empty key and service",
			config: map[string]any{"kmsauth.key_id": "", "kmsauth.service_id": ""},
			want:   "kmsauth.key_id is required",
		},
		{
			// Neither key_id nor service_id: KMSAuth stays off, as before.
			name:   "region and TTL only",
			config: map[string]any{"kmsauth.region": "us-east-2", "kmsauth.max_valid_until": "1h"},
			want:   caReadError,
		},
		{
			name:   "no kmsauth block",
			config: map[string]any{},
			want:   caReadError,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetConfig(t)
			viper.Set("ca.path", missingCAPath)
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

// The same rules must hold for a config file, where an empty value is still "set".
func TestKMSAuthConfigurationFromFile(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "block without region",
			yaml: "kmsauth:\n  key_id: " + testAuthARN + "\n  service_id: ssh\n  max_valid_until: 24h\n",
			want: "KMSAuth token",
		},
		{
			name: "example block left unfilled",
			yaml: "kmsauth:\n  key_id: ''\n  service_id: ''\n  region: us-east-1\n  max_valid_until: 24h\n",
			want: "kmsauth.key_id is required",
		},
		{
			name: "service commented out",
			yaml: "kmsauth:\n  key_id: " + testAuthARN + "\n  # service_id: ssh\n  region: us-east-1\n",
			want: "kmsauth.service_id is required",
		},
		{
			name: "block removed",
			yaml: "ca:\n  storage: file\n",
			want: caReadError,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetConfig(t)
			viper.SetConfigType("yaml")
			require.NoError(t, viper.ReadConfig(strings.NewReader(tt.yaml)))
			viper.Set("ca.path", missingCAPath)
			_, err := GenerateCertificate(&CertificateRequest{
				CertType:   "user",
				Username:   "alice",
				ValidUntil: "1h",
			})
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

// The Lambda can be configured through CERTONID_* variables alone.
func TestKMSAuthConfigurationFromEnvironment(t *testing.T) {
	resetConfig(t)
	viper.AutomaticEnv()
	viper.SetEnvPrefix(utils.EnvPrefix)
	viper.SetEnvKeyReplacer(utils.EnvStrReplacer)
	viper.Set("ca.path", missingCAPath)
	req := &CertificateRequest{CertType: "user", Username: "alice", ValidUntil: "1h"}

	_, err := GenerateCertificate(req)
	assert.ErrorContains(t, err, caReadError)

	t.Setenv("CERTONID_KMSAUTH_KEY_ID", testAuthARN)
	_, err = GenerateCertificate(req)
	assert.ErrorContains(t, err, "kmsauth.service_id is required")

	t.Setenv("CERTONID_KMSAUTH_SERVICE_ID", "ssh")
	_, err = GenerateCertificate(req)
	assert.ErrorContains(t, err, "KMSAuth token")
}

// Every request type except "host" is signed as a user certificate, so it needs a token.
func TestKMSAuthAppliesToEveryNonHostType(t *testing.T) {
	for _, certType := range []string{"user", "", "admin", "HOST", " host"} {
		t.Run("type "+certType, func(t *testing.T) {
			resetConfig(t)
			client := useTestKMSCA(t)
			viper.Set("kmsauth.key_id", testAuthARN)
			viper.Set("kmsauth.service_id", "ssh")
			_, err := GenerateCertificate(&CertificateRequest{
				CertType:   certType,
				Username:   "alice",
				Hostnames:  "example.com",
				Key:        testPublicKey(t),
				ValidUntil: "10m",
			})
			assert.ErrorContains(t, err, "KMSAuth token")
			assert.Empty(t, client.operations)
		})
	}
}

func TestKMSAuthRejectsInvalidTokens(t *testing.T) {
	tests := []struct {
		name           string
		token          string
		maxValidUntil  string
		want           string
		wantOperations []string
	}{
		{
			name:          "token is not base64",
			token:         "not a token!",
			maxValidUntil: "1h",
			want:          "illegal base64",
		},
		{
			// The fake KMS returns a 30 minute token.
			name:           "token lifetime above kmsauth.max_valid_until",
			token:          testKMSAuthToken,
			maxValidUntil:  "10m",
			want:           "longer than",
			wantOperations: []string{"Decrypt"},
		},
		{
			name:          "invalid kmsauth.max_valid_until",
			token:         testKMSAuthToken,
			maxValidUntil: "soon",
			want:          "Invalid KMSAuth ValidUntil value",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetConfig(t)
			client := useTestKMSCA(t)
			viper.Set("kmsauth.key_id", testAuthARN)
			viper.Set("kmsauth.service_id", "ssh")
			viper.Set("kmsauth.region", "us-east-2")
			viper.Set("kmsauth.max_valid_until", tt.maxValidUntil)
			_, err := GenerateCertificate(&CertificateRequest{
				CertType:     "user",
				Username:     "alice@example.com",
				Key:          testPublicKey(t),
				ValidUntil:   "10m",
				KMSAuthToken: tt.token,
			})
			assert.ErrorContains(t, err, tt.want)
			// The CA key is never queried or used for a rejected token.
			assert.Equal(t, tt.wantOperations, client.operations)
		})
	}
}

// Host certificates never use KMSAuth, whatever the kmsauth block looks like.
func TestHostCertificateSkipsKMSAuth(t *testing.T) {
	tests := []struct {
		name   string
		config map[string]any
	}{
		{name: "KMSAuth configured", config: map[string]any{"kmsauth.key_id": testAuthARN, "kmsauth.service_id": "ssh"}},
		{name: "KMSAuth incomplete", config: map[string]any{"kmsauth.key_id": testAuthARN}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetConfig(t)
			client := useTestKMSCA(t)
			viper.Set("certificates.host.max_valid_until", "1h")
			for key, value := range tt.config {
				viper.Set(key, value)
			}
			certText, err := GenerateCertificate(&CertificateRequest{
				CertType:   "host",
				Hostnames:  "example.com",
				Key:        testPublicKey(t),
				ValidUntil: "10m",
			})
			require.NoError(t, err)
			assert.Equal(t, []string{"GetPublicKey", "Sign"}, client.operations)
			assert.Equal(t, uint32(ssh.HostCert), parseTestCert(t, certText).CertType)
		})
	}
}
