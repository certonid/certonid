package sshca

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/certonid/certonid/kmsauth"
	"github.com/stretchr/testify/require"
)

const (
	testCAARN   = "arn:aws:kms:us-east-2:123456789012:key/ca"
	testAuthARN = "arn:aws:kms:us-east-2:123456789012:key/auth"
)

type testKMSServer struct {
	server     *httptest.Server
	operations []string
}

func newTestKMSServer(t *testing.T) *testKMSServer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return newTestKMSServerWithCA(t, key, "RSA_2048", "RSASSA_PKCS1_V1_5_SHA_512", crypto.SHA512)
}

// newTestKMSServerWithCA serves a CA key of any kind. The key signs like KMS
// does: PKCS#1 v1.5 for RSA, DER encoded for ECDSA.
func newTestKMSServerWithCA(t *testing.T, key crypto.Signer, keySpec, algorithm string, hash crypto.Hash) *testKMSServer {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	client := &testKMSServer{}
	client.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")
		client.operations = append(client.operations, op)
		var in struct {
			KeyID             string `json:"KeyId"`
			Message           []byte
			MessageType       string
			SigningAlgorithm  string
			EncryptionContext map[string]string
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Error(err)
			http.Error(w, "bad request", 400)
			return
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		var out any
		switch op {
		case "Decrypt":
			if in.EncryptionContext["from"] != "alice@example.com" || in.EncryptionContext["to"] != "ssh" || in.EncryptionContext["user_type"] != "user" {
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"__type":"InvalidCiphertextException","message":"context mismatch"}`))
				return
			}
			token, err := json.Marshal(kmsauth.NewToken(30 * time.Minute))
			if err != nil {
				t.Error(err)
				return
			}
			out = map[string]any{"KeyId": testAuthARN, "Plaintext": token}
		case "GetPublicKey":
			if in.KeyID != testCAARN {
				t.Errorf("unexpected CA %q", in.KeyID)
			}
			out = map[string]any{
				"KeyId":             testCAARN,
				"PublicKey":         der,
				"KeySpec":           keySpec,
				"KeyUsage":          "SIGN_VERIFY",
				"SigningAlgorithms": []string{algorithm},
			}
		case "Sign":
			if in.KeyID != testCAARN || in.MessageType != "DIGEST" || in.SigningAlgorithm != algorithm || len(in.Message) != hash.Size() {
				t.Error("incorrect KMS signing parameters")
			}
			signature, err := key.Sign(rand.Reader, in.Message, hash)
			if err != nil {
				t.Error(err)
				return
			}
			out = map[string]any{"KeyId": testCAARN, "Signature": signature, "SigningAlgorithm": in.SigningAlgorithm}
		default:
			t.Errorf("unexpected operation %q", op)
			http.Error(w, "unexpected", 400)
			return
		}
		if err := json.NewEncoder(w).Encode(out); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(client.server.Close)
	return client
}
