package kmsauth

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/certonid/certonid/adapters/awscloud"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testAuthKey  = "arn:aws:kms:us-east-2:123456789012:key/auth"
	otherAuthKey = "arn:aws:kms:us-east-2:123456789012:key/other"
)

// fakeKMS "encrypts" by wrapping the plaintext with its key and encryption
// context, and decrypts only when the same context is presented again.
type fakeKMS struct {
	operations []string
}

type fakeCiphertext struct {
	KeyID     string
	Plaintext []byte
	Context   map[string]string
}

func newFakeKMSClient(t *testing.T) (*fakeKMS, *awscloud.KMSClient) {
	t.Helper()
	fake := &fakeKMS{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")
		fake.operations = append(fake.operations, op)
		var in struct {
			KeyID             string `json:"KeyId"`
			Plaintext         []byte
			CiphertextBlob    []byte
			EncryptionContext map[string]string
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Error(err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		var out any
		switch op {
		case "Encrypt":
			blob, err := json.Marshal(fakeCiphertext{KeyID: in.KeyID, Plaintext: in.Plaintext, Context: in.EncryptionContext})
			if err != nil {
				t.Error(err)
				return
			}
			out = map[string]any{"KeyId": in.KeyID, "CiphertextBlob": blob}
		case "Decrypt":
			var sealed fakeCiphertext
			if err := json.Unmarshal(in.CiphertextBlob, &sealed); err != nil || !maps.Equal(sealed.Context, in.EncryptionContext) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"__type":"InvalidCiphertextException","message":"context mismatch"}`))
				return
			}
			out = map[string]any{"KeyId": sealed.KeyID, "Plaintext": sealed.Plaintext}
		default:
			t.Errorf("unexpected operation %q", op)
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		if err := json.NewEncoder(w).Encode(out); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	t.Setenv("AWS_ENDPOINT_URL_KMS", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	client, err := awscloud.New("")
	require.NoError(t, err)
	return fake, client.KmsClient("us-east-2")
}

func testContext(username string) *AuthContextV2 {
	return &AuthContextV2{From: username, To: "ssh", UserType: "user"}
}

// sealToken stores an arbitrary plaintext the way the fake KMS would encrypt it.
func sealToken(t *testing.T, keyID string, plaintext []byte, ctx AuthContext) string {
	t.Helper()
	blob, err := json.Marshal(fakeCiphertext{KeyID: keyID, Plaintext: plaintext, Context: ctx.GetKMSContext()})
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(blob)
}

func TestTokenRoundTrip(t *testing.T) {
	fake, client := newFakeKMSClient(t)
	generator := NewTokenGenerator(testAuthKey, TokenVersion2, 30*time.Minute, "", testContext("alice"), client)
	require.NoError(t, generator.Validate())

	encrypted, err := generator.GetEncryptedToken(true)
	require.NoError(t, err)
	assert.Equal(t, []string{"Encrypt"}, fake.operations)

	validator := NewTokenValidator(testAuthKey, testContext("alice"), time.Hour, client)
	assert.NoError(t, validator.ValidateToken(encrypted.String()))
}

func TestValidateTokenRejections(t *testing.T) {
	_, client := newFakeKMSClient(t)
	alice := testContext("alice")
	generator := NewTokenGenerator(testAuthKey, TokenVersion2, 30*time.Minute, "", alice, client)
	encrypted, err := generator.GetEncryptedToken(true)
	require.NoError(t, err)
	token := encrypted.String()

	expired := NewToken(30 * time.Minute)
	expired.NotBefore = TokenTime{time.Now().UTC().Add(-2 * time.Hour)}
	expired.NotAfter = TokenTime{time.Now().UTC().Add(-90 * time.Minute)}
	expiredJSON, err := json.Marshal(expired)
	require.NoError(t, err)

	tests := []struct {
		name      string
		token     string
		authKey   string
		context   AuthContext
		lifetime  time.Duration
		wantError string
	}{
		{name: "token of another user", token: token, authKey: testAuthKey, context: testContext("mallory"), lifetime: time.Hour, wantError: "context mismatch"},
		{name: "token for another service", token: token, authKey: testAuthKey, context: &AuthContextV2{From: "alice", To: "db", UserType: "user"}, lifetime: time.Hour, wantError: "context mismatch"},
		{name: "token encrypted with another key", token: token, authKey: otherAuthKey, context: alice, lifetime: time.Hour, wantError: "Invalid KMS key used"},
		{name: "token lifetime above the limit", token: token, authKey: testAuthKey, context: alice, lifetime: 10 * time.Minute, wantError: "longer than"},
		{name: "expired token", token: sealToken(t, testAuthKey, expiredJSON, alice), authKey: testAuthKey, context: alice, lifetime: time.Hour, wantError: "Invalid time validity"},
		{name: "plaintext is not a token", token: sealToken(t, testAuthKey, []byte("not json"), alice), authKey: testAuthKey, context: alice, lifetime: time.Hour, wantError: "invalid character"},
		{name: "token is not base64", token: "not a token!", authKey: testAuthKey, context: alice, lifetime: time.Hour, wantError: "illegal base64"},
		{name: "token is not KMS ciphertext", token: base64.StdEncoding.EncodeToString([]byte("garbage")), authKey: testAuthKey, context: alice, lifetime: time.Hour, wantError: "context mismatch"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			validator := NewTokenValidator(tt.authKey, tt.context, tt.lifetime, client)
			assert.ErrorContains(t, validator.ValidateToken(tt.token), tt.wantError)
		})
	}
}

func TestTokenGeneratorCache(t *testing.T) {
	fake, client := newFakeKMSClient(t)
	cacheFile := filepath.Join(t.TempDir(), "cache", "token.json")
	generator := NewTokenGenerator(testAuthKey, TokenVersion2, 30*time.Minute, cacheFile, testContext("alice"), client)

	first, err := generator.GetEncryptedToken(false)
	require.NoError(t, err)
	info, err := os.Stat(cacheFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

	// A valid cached token is reused without calling KMS again.
	second, err := generator.GetEncryptedToken(false)
	require.NoError(t, err)
	assert.Equal(t, first.String(), second.String())
	assert.Equal(t, []string{"Encrypt"}, fake.operations)

	// skipCache always asks KMS for a new token.
	_, err = generator.GetEncryptedToken(true)
	require.NoError(t, err)
	assert.Equal(t, []string{"Encrypt", "Encrypt"}, fake.operations)

	// A token cached for another identity must not be handed out.
	fake.operations = nil
	other := NewTokenGenerator(testAuthKey, TokenVersion2, 30*time.Minute, cacheFile, testContext("mallory"), client)
	third, err := other.GetEncryptedToken(false)
	require.NoError(t, err)
	assert.NotEqual(t, first.String(), third.String())
	assert.Equal(t, []string{"Encrypt"}, fake.operations)
	validator := NewTokenValidator(testAuthKey, testContext("mallory"), time.Hour, client)
	assert.NoError(t, validator.ValidateToken(third.String()))
}

func TestTokenGeneratorIgnoresExpiredCache(t *testing.T) {
	fake, client := newFakeKMSClient(t)
	cacheFile := filepath.Join(t.TempDir(), "token.json")
	alice := testContext("alice")
	stale := &TokenCache{
		Token: Token{
			NotBefore: TokenTime{time.Now().UTC().Add(-time.Hour)},
			// Inside the clock skew window, so it is already treated as expired.
			NotAfter: TokenTime{time.Now().UTC().Add(time.Minute)},
		},
		EncryptedToken: "stale",
		AuthContext:    alice.GetKMSContext(),
	}
	data, err := json.Marshal(stale)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cacheFile, data, 0600))

	generator := NewTokenGenerator(testAuthKey, TokenVersion2, 30*time.Minute, cacheFile, alice, client)
	encrypted, err := generator.GetEncryptedToken(false)
	require.NoError(t, err)
	assert.NotEqual(t, "stale", encrypted.String())
	assert.Equal(t, []string{"Encrypt"}, fake.operations)
}

func TestTokenGeneratorRejectsCorruptCache(t *testing.T) {
	fake, client := newFakeKMSClient(t)
	cacheFile := filepath.Join(t.TempDir(), "token.json")
	require.NoError(t, os.WriteFile(cacheFile, []byte("{broken"), 0600))

	generator := NewTokenGenerator(testAuthKey, TokenVersion2, 30*time.Minute, cacheFile, testContext("alice"), client)
	_, err := generator.GetEncryptedToken(false)
	assert.ErrorContains(t, err, "Could not unmarshal token cache")
	assert.Empty(t, fake.operations)
}

func TestTokenGeneratorValidate(t *testing.T) {
	var missing *TokenGenerator
	assert.Error(t, missing.Validate())

	incomplete := NewTokenGenerator(testAuthKey, TokenVersion2, time.Hour, "", &AuthContextV2{From: "alice"}, nil)
	assert.Error(t, incomplete.Validate())
}

func TestAuthContextValidation(t *testing.T) {
	var nilV1 *AuthContextV1
	var nilV2 *AuthContextV2
	assert.Error(t, nilV1.Validate())
	assert.Error(t, nilV2.Validate())
	assert.Error(t, (&AuthContextV1{From: "alice"}).Validate())
	assert.Error(t, (&AuthContextV2{From: "alice", To: "ssh"}).Validate())
}

func TestTokenJSON(t *testing.T) {
	token := &Token{
		NotBefore: TokenTime{time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)},
		NotAfter:  TokenTime{time.Date(2026, 1, 2, 3, 34, 5, 0, time.UTC)},
	}
	data, err := json.Marshal(token)
	require.NoError(t, err)
	assert.JSONEq(t, `{"not_before":"20260102T030405Z","not_after":"20260102T033405Z"}`, string(data))

	parsed := &Token{}
	require.NoError(t, json.Unmarshal(data, parsed))
	assert.True(t, token.NotBefore.Equal(parsed.NotBefore.Time))
	assert.True(t, token.NotAfter.Equal(parsed.NotAfter.Time))

	assert.Error(t, json.Unmarshal([]byte(`{"not_before":"2026-01-02T03:04:05Z"}`), &Token{}))
}

func TestTokenNotYetValid(t *testing.T) {
	token := NewToken(30 * time.Minute)
	token.NotBefore = TokenTime{time.Now().UTC().Add(10 * time.Minute)}
	token.NotAfter = TokenTime{time.Now().UTC().Add(20 * time.Minute)}
	assert.ErrorContains(t, token.IsValid(time.Hour), "Invalid time validity")
}
