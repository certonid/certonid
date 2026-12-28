package signer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/certonid/certonid/utils"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func resetSignerConfig(t *testing.T) {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
}

func signTestCert(t *testing.T, req *SignRequest) *ssh.Certificate {
	t.Helper()
	s, err := New(generateTestCAKey(t), nil)
	require.NoError(t, err)
	if req.Key == "" {
		req.Key = generateTestUserPubKey(t)
	}
	text, err := s.SignKey(req)
	require.NoError(t, err)
	assert.False(t, strings.HasSuffix(text, "\n"))
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	require.NoError(t, err)
	cert, ok := parsed.(*ssh.Certificate)
	require.True(t, ok)
	return cert
}

func TestUserCertificateOptionsFromConfig(t *testing.T) {
	resetSignerConfig(t)
	viper.Set("certificates.user.max_valid_until", "1h")
	viper.Set("certificates.user.additional_principals", []string{"ubuntu", "ec2-user"})
	viper.Set("certificates.user.critical_options", []string{
		"source-address 10.0.0.0/8",
		"force-command=/usr/bin/true",
		"verify-required",
	})
	viper.Set("certificates.user.extensions", []string{"permit-pty"})
	// Host settings must not leak into user certificates.
	viper.Set("certificates.host.additional_principals", []string{"example.com"})

	cert := signTestCert(t, &SignRequest{
		CertType:   utils.UserCertType,
		Username:   " alice ",
		Hostnames:  "ignored.example.com",
		ValidUntil: time.Now().UTC().Add(10 * time.Minute),
	})

	assert.Equal(t, uint32(ssh.UserCert), cert.CertType)
	assert.Equal(t, []string{"alice", "ubuntu", "ec2-user"}, cert.ValidPrincipals)
	assert.Equal(t, map[string]string{
		"source-address":  "10.0.0.0/8",
		"force-command":   "/usr/bin/true",
		"verify-required": "",
	}, cert.CriticalOptions)
	assert.Equal(t, map[string]string{"permit-pty": ""}, cert.Extensions)
	assert.True(t, strings.HasPrefix(cert.KeyId, "alice_"), cert.KeyId)
	assert.Equal(t, ssh.KeyAlgoRSASHA512, cert.Signature.Format)
}

func TestCertificateDefaults(t *testing.T) {
	resetSignerConfig(t)
	cert := signTestCert(t, &SignRequest{
		CertType:   utils.UserCertType,
		Username:   "alice",
		ValidUntil: time.Now().UTC().Add(10 * time.Minute),
	})

	assert.Equal(t, []string{"alice"}, cert.ValidPrincipals)
	assert.Empty(t, cert.CriticalOptions)
	extensions := make([]string, 0, len(cert.Extensions))
	for name := range cert.Extensions {
		extensions = append(extensions, name)
	}
	assert.ElementsMatch(t, defaultExtensions, extensions)
	assert.WithinDuration(t, time.Now().Add(-utils.TimeSkew), time.Unix(int64(cert.ValidAfter), 0), 5*time.Second)
}

func TestHostCertificatePrincipals(t *testing.T) {
	resetSignerConfig(t)
	viper.Set("certificates.host.additional_principals", []string{"internal.example.com"})
	viper.Set("certificates.user.additional_principals", []string{"ubuntu"})

	cert := signTestCert(t, &SignRequest{
		CertType:   utils.HostCertType,
		Username:   "ignored",
		Hostnames:  " a.example.com, ,b.example.com ",
		ValidUntil: time.Now().UTC().Add(10 * time.Minute),
	})

	assert.Equal(t, uint32(ssh.HostCert), cert.CertType)
	assert.Equal(t, []string{"a.example.com", "b.example.com", "internal.example.com"}, cert.ValidPrincipals)
	assert.True(t, strings.HasPrefix(cert.KeyId, "a.example.com_"), cert.KeyId)
}

// Anything that is not a host request is signed as a user certificate.
func TestUnknownCertTypeBecomesUser(t *testing.T) {
	resetSignerConfig(t)
	viper.Set("certificates.user.additional_principals", []string{"ubuntu"})
	viper.Set("certificates.host.additional_principals", []string{"example.com"})

	for _, certType := range []string{"", "admin", "HOST"} {
		cert := signTestCert(t, &SignRequest{
			CertType:   certType,
			Username:   "alice",
			Hostnames:  "example.org",
			ValidUntil: time.Now().UTC().Add(10 * time.Minute),
		})
		assert.Equal(t, uint32(ssh.UserCert), cert.CertType, "type %q", certType)
		assert.Equal(t, []string{"alice", "ubuntu"}, cert.ValidPrincipals, "type %q", certType)
	}
}

func TestCertificateTTL(t *testing.T) {
	tests := []struct {
		name      string
		maxTTL    string
		requested time.Duration
		want      time.Duration
	}{
		{name: "request below the limit", maxTTL: "1h", requested: 10 * time.Minute, want: 10 * time.Minute},
		{name: "request above the limit", maxTTL: "1h", requested: 48 * time.Hour, want: time.Hour},
		{name: "request in the past", maxTTL: "1h", requested: -time.Minute, want: time.Hour},
		{name: "invalid limit falls back to 24h", maxTTL: "forever", requested: 48 * time.Hour, want: 24 * time.Hour},
		{name: "missing limit falls back to 24h", maxTTL: "", requested: 48 * time.Hour, want: 24 * time.Hour},
	}
	for _, tt := range tests {
		for _, certType := range []string{utils.UserCertType, utils.HostCertType} {
			t.Run(tt.name+" "+certType, func(t *testing.T) {
				resetSignerConfig(t)
				if tt.maxTTL != "" {
					viper.Set("certificates."+certType+".max_valid_until", tt.maxTTL)
				}
				cert := signTestCert(t, &SignRequest{
					CertType:   certType,
					Username:   "alice",
					Hostnames:  "example.com",
					ValidUntil: time.Now().UTC().Add(tt.requested),
				})
				assert.WithinDuration(t, time.Now().Add(tt.want), time.Unix(int64(cert.ValidBefore), 0), 5*time.Second)
			})
		}
	}
}

func TestSignerErrors(t *testing.T) {
	resetSignerConfig(t)

	_, err := New([]byte("not a key"), nil)
	assert.ErrorContains(t, err, "Error parse private key")

	_, err = New(generateTestCAKey(t), []byte("unexpected passphrase"))
	assert.ErrorContains(t, err, "Error parse private key")

	_, err = NewFromSigner(nil)
	assert.ErrorContains(t, err, "CA signer is required")

	s, err := New(generateTestCAKey(t), nil)
	require.NoError(t, err)
	_, err = s.SignKey(&SignRequest{CertType: utils.UserCertType, Username: "alice", Key: "not a public key"})
	assert.ErrorContains(t, err, "Error to parse public key")
}

// useRandomKMS points the AWS SDK at a fake KMS serving GenerateRandom and
// records the region each request was signed for.
func useRandomKMS(t *testing.T, fail bool) *[]string {
	t.Helper()
	regions := &[]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if op := r.Header.Get("X-Amz-Target"); op != "TrentService.GenerateRandom" {
			t.Errorf("unexpected operation %q", op)
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		// Authorization: AWS4-HMAC-SHA256 Credential=<key>/<date>/<region>/kms/aws4_request, ...
		if scope := strings.Split(r.Header.Get("Authorization"), "/"); len(scope) > 2 {
			*regions = append(*regions, scope[2])
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		if fail {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"KMSInternalException","message":"no entropy"}`))
			return
		}
		var in struct{ NumberOfBytes int }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Error(err)
			return
		}
		random := make([]byte, in.NumberOfBytes)
		if _, err := rand.Read(random); err != nil {
			t.Error(err)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"Plaintext": random}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	t.Setenv("AWS_ENDPOINT_URL_KMS", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	return regions
}

func TestKMSRandomSource(t *testing.T) {
	tests := []struct {
		name       string
		config     map[string]string
		wantRegion string
	}{
		{
			name:       "own region",
			config:     map[string]string{"certificates.random_seed.region": "eu-west-1", "ca.passphrase.region": "eu-central-1"},
			wantRegion: "eu-west-1",
		},
		{
			name:       "falls back to the passphrase region",
			config:     map[string]string{"ca.passphrase.region": "eu-central-1"},
			wantRegion: "eu-central-1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetSignerConfig(t)
			regions := useRandomKMS(t, false)
			viper.Set("certificates.random_seed.source", "AWS_KMS")
			for key, value := range tt.config {
				viper.Set(key, value)
			}
			cert := signTestCert(t, &SignRequest{
				CertType:   utils.UserCertType,
				Username:   "alice",
				ValidUntil: time.Now().UTC().Add(10 * time.Minute),
			})
			assert.Len(t, cert.Nonce, 32)
			require.NotEmpty(t, *regions)
			for _, region := range *regions {
				assert.Equal(t, tt.wantRegion, region)
			}
		})
	}
}

// A certificate is not issued when the configured random source fails.
func TestKMSRandomSourceFailure(t *testing.T) {
	resetSignerConfig(t)
	useRandomKMS(t, true)
	viper.Set("certificates.random_seed.source", "aws_kms")
	viper.Set("certificates.random_seed.region", "eu-west-1")
	s, err := New(generateTestCAKey(t), nil)
	require.NoError(t, err)
	_, err = s.SignKey(&SignRequest{
		CertType:   utils.UserCertType,
		Username:   "alice",
		Key:        generateTestUserPubKey(t),
		ValidUntil: time.Now().UTC().Add(10 * time.Minute),
	})
	assert.ErrorContains(t, err, "Error sign public key")
}

// The signature algorithm follows the type of the CA key.
func TestCAKeyTypes(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name       string
		key        crypto.PrivateKey
		passphrase string
		want       string
	}{
		{name: "RSA", key: rsaKey, want: ssh.KeyAlgoRSASHA512},
		{name: "Ed25519", key: ed25519Key, want: ssh.KeyAlgoED25519},
		{name: "Ed25519 with passphrase", key: ed25519Key, passphrase: "secret", want: ssh.KeyAlgoED25519},
		{name: "ECDSA P-256", key: p256Key, want: ssh.KeyAlgoECDSA256},
		{name: "ECDSA P-384", key: p384Key, want: ssh.KeyAlgoECDSA384},
		{name: "ECDSA P-521", key: p521Key, want: ssh.KeyAlgoECDSA521},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetSignerConfig(t)
			var block *pem.Block
			var err error
			if tt.passphrase != "" {
				block, err = ssh.MarshalPrivateKeyWithPassphrase(tt.key, "ca", []byte(tt.passphrase))
			} else {
				block, err = ssh.MarshalPrivateKey(tt.key, "ca")
			}
			require.NoError(t, err)
			s, err := New(pem.EncodeToMemory(block), []byte(tt.passphrase))
			require.NoError(t, err)

			for _, certType := range []string{utils.UserCertType, utils.HostCertType} {
				text, err := s.SignKey(&SignRequest{
					CertType:   certType,
					Username:   "alice",
					Hostnames:  "example.com",
					Key:        generateTestUserPubKey(t),
					ValidUntil: time.Now().UTC().Add(10 * time.Minute),
				})
				require.NoError(t, err)
				parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
				require.NoError(t, err)
				cert := parsed.(*ssh.Certificate)
				assert.Equal(t, tt.want, cert.Signature.Format)

				// The certificate verifies against the CA public key.
				caSigner, err := ssh.NewSignerFromKey(tt.key)
				require.NoError(t, err)
				assert.Equal(t, caSigner.PublicKey().Marshal(), cert.SignatureKey.Marshal())
				principal := "alice"
				if certType == utils.HostCertType {
					principal = "example.com"
				}
				assert.NoError(t, (&ssh.CertChecker{}).CheckCert(principal, cert))
			}
		})
	}
}
