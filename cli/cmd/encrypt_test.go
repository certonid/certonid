package cmd

import (
	"encoding/base64"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testSymmetricKey = "0123456789abcdef0123456789abcdef"
	testKMSKey       = "arn:aws:kms:eu-west-1:123456789012:key/secrets"
)

// logged returns one field of the log entry with the given message.
func logged(t *testing.T, result cliResult, message, field string) string {
	t.Helper()
	entry := result.log(message)
	require.NotNil(t, entry, "no %q log entry in: %s", message, result.stdout)
	value, _ := entry[field].(string)
	return value
}

func TestEncryptStringSymmetric(t *testing.T) {
	cli := newCLI(t)
	t.Setenv("CERTONID_SYMMETRIC_KEY", testSymmetricKey)

	encrypted := cli.run("encrstr", "ca passphrase")
	require.Equal(t, noExit, encrypted.code)
	ciphertext := logged(t, encrypted, "Successfully encrypted", "text")
	assert.NotEmpty(t, ciphertext)
	assert.NotContains(t, encrypted.stdout, "ca passphrase")

	decrypted := cli.run("decrstr", ciphertext)
	require.Equal(t, noExit, decrypted.code)
	assert.Equal(t, "ca passphrase", logged(t, decrypted, "Successfully decrypted", "text"))

	// Each encryption uses a fresh nonce.
	again := cli.run("encrstr", "-t", "symmetric", "ca passphrase")
	assert.NotEqual(t, ciphertext, logged(t, again, "Successfully encrypted", "text"))
}

func TestEncryptStringErrors(t *testing.T) {
	cli := newCLI(t)
	t.Setenv("CERTONID_SYMMETRIC_KEY", testSymmetricKey)

	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "encrstr without text", args: []string{"encrstr"}, want: "requires at least 1 arg"},
		{name: "decrstr without text", args: []string{"decrstr"}, want: "requires at least 1 arg"},
		{name: "decrstr of plain text", args: []string{"decrstr", "not encrypted"}, want: "Error to decode base64"},
		{name: "decrstr of foreign ciphertext", args: []string{"decrstr", "bm90IGVuY3J5cHRlZCBhdCBhbGwsIHNvcnJ5IQ=="}, want: "authentication failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := cli.run(tt.args...)
			assert.Equal(t, 1, result.code)
			assert.Contains(t, result.errors(), tt.want)
		})
	}
}

func TestEncryptStringNeedsSymmetricKey(t *testing.T) {
	cli := newCLI(t)
	// Register the restore of the original value, then drop the variable.
	t.Setenv("CERTONID_SYMMETRIC_KEY", testSymmetricKey)
	require.NoError(t, os.Unsetenv("CERTONID_SYMMETRIC_KEY"))

	result := cli.run("encrstr", "secret")
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "CERTONID_SYMMETRIC_KEY not set")

	t.Setenv("CERTONID_SYMMETRIC_KEY", "too short")
	result = cli.run("encrstr", "secret")
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "Error to init aes cipher")
}

func TestEncryptStringWithKMS(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	cli.useAWSProfile("secrets", "SECRETSKEY", "ap-south-1")

	encrypted := cli.run("encrstr", "-t", "aws_kms", "--aws-kms-key-id", testKMSKey, "--aws-kms-region", "eu-west-1", "ca passphrase")
	require.Equal(t, noExit, encrypted.code, encrypted.stdout)
	ciphertext := logged(t, encrypted, "Successfully encrypted", "text")
	_, err := base64.StdEncoding.DecodeString(ciphertext)
	require.NoError(t, err)

	// A named profile supplies its own credentials.
	decrypted := cli.run("decrstr", "-t", "AWS_KMS", "--aws-kms-profile", "secrets", ciphertext)
	require.Equal(t, noExit, decrypted.code, decrypted.stdout)
	assert.Equal(t, "ca passphrase", logged(t, decrypted, "Successfully decrypted", "text"))

	calls := aws.kms()
	require.Len(t, calls, 2)
	assert.Equal(t, kmsCall{Operation: "Encrypt", Region: "eu-west-1", AccessKey: "DEFAULTKEY", KeyID: testKMSKey, Plaintext: []byte("ca passphrase")}, calls[0])
	assert.Equal(t, "Decrypt", calls[1].Operation)
	assert.Equal(t, "SECRETSKEY", calls[1].AccessKey)

	rejected := cli.run("decrstr", "-t", "aws_kms", base64.StdEncoding.EncodeToString([]byte("foreign")))
	assert.Equal(t, 1, rejected.code)
	assert.Contains(t, rejected.errors(), "Error in decrypt data by AWS KMS")

	unknown := cli.run("encrstr", "-t", "aws_kms", "--aws-kms-profile", "missing", "secret")
	assert.Equal(t, 1, unknown.code)
	assert.Contains(t, unknown.errors(), "failed loading aws config")
}

func TestEncryptFileSymmetric(t *testing.T) {
	cli := newCLI(t)
	t.Setenv("CERTONID_SYMMETRIC_KEY", testSymmetricKey)
	original := cli.writeFile("~/ca/ca.pem", "-----BEGIN PRIVATE KEY-----\nsecret\n")

	// The path is given relative to the home directory.
	encrypted := cli.run("encrfile", "~/ca/ca.pem")
	require.Equal(t, noExit, encrypted.code, encrypted.stdout)
	assert.Equal(t, original+".enc", logged(t, encrypted, "Successfully encrypted file", "encrypted"))
	info, err := os.Stat(original + ".enc")
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
	ciphertext, err := os.ReadFile(original + ".enc")
	require.NoError(t, err)
	assert.NotContains(t, string(ciphertext), "secret")

	decrypted := cli.run("decrfile", "~/ca/ca.pem.enc")
	require.Equal(t, noExit, decrypted.code, decrypted.stdout)
	restored, err := os.ReadFile(original + ".enc.orig")
	require.NoError(t, err)
	assert.Equal(t, "-----BEGIN PRIVATE KEY-----\nsecret\n", string(restored))
	info, err = os.Stat(original + ".enc.orig")
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

	// Existing output files are never overwritten.
	result := cli.run("encrfile", original)
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "Error creating file")
	result = cli.run("decrfile", original+".enc")
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "Error creating file")
	unchanged, err := os.ReadFile(original + ".enc")
	require.NoError(t, err)
	assert.Equal(t, ciphertext, unchanged)
}

func TestEncryptFileErrors(t *testing.T) {
	cli := newCLI(t)
	t.Setenv("CERTONID_SYMMETRIC_KEY", testSymmetricKey)
	plain := cli.writeFile("~/plain.txt", "not encrypted")

	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "encrfile without path", args: []string{"encrfile"}, want: "requires at least 1 arg"},
		{name: "decrfile without path", args: []string{"decrfile"}, want: "requires at least 1 arg"},
		{name: "encrfile of a missing file", args: []string{"encrfile", cli.path("~/missing")}, want: "Error to read file"},
		{name: "decrfile of a missing file", args: []string{"decrfile", cli.path("~/missing.enc")}, want: "Error to read file"},
		{name: "decrfile of a plain file", args: []string{"decrfile", plain}, want: "Error to decode base64"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := cli.run(tt.args...)
			assert.Equal(t, 1, result.code)
			assert.Contains(t, result.errors(), tt.want)
		})
	}
	// A failed decryption leaves no output file behind.
	_, err := os.Stat(plain + ".orig")
	assert.True(t, os.IsNotExist(err))
}

func TestEncryptFileWithKMS(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	original := cli.writeFile("~/ca.pem", "ca private key")

	encrypted := cli.run("encrfile", "-t", "aws_kms", "--aws-kms-key-id", testKMSKey, "--aws-kms-region", "eu-west-1", original)
	require.Equal(t, noExit, encrypted.code, encrypted.stdout)
	decrypted := cli.run("decrfile", "-t", "aws_kms", "--aws-kms-region", "eu-central-1", original+".enc")
	require.Equal(t, noExit, decrypted.code, decrypted.stdout)
	restored, err := os.ReadFile(original + ".enc.orig")
	require.NoError(t, err)
	assert.Equal(t, "ca private key", string(restored))

	calls := aws.kms()
	require.Len(t, calls, 2)
	assert.Equal(t, kmsCall{Operation: "Encrypt", Region: "eu-west-1", AccessKey: "DEFAULTKEY", KeyID: testKMSKey, Plaintext: []byte("ca private key")}, calls[0])
	assert.Equal(t, "Decrypt", calls[1].Operation)
	assert.Equal(t, "eu-central-1", calls[1].Region)
}

// A failed KMS call must stop the command instead of producing empty output.
func TestEncryptStopsOnKMSFailure(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	plain := cli.writeFile("~/ca.pem", "ca private key")
	foreign := cli.writeFile("~/foreign.enc", base64.StdEncoding.EncodeToString([]byte("foreign")))

	result := cli.run("decrfile", "-t", "aws_kms", foreign)
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "Error in decrypt data by AWS KMS")
	_, err := os.Stat(foreign + ".orig")
	assert.True(t, os.IsNotExist(err))

	aws.failKMS = true
	result = cli.run("encrfile", "-t", "aws_kms", "--aws-kms-key-id", testKMSKey, plain)
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "Error in encrypt data by AWS KMS")
	_, err = os.Stat(plain + ".enc")
	assert.True(t, os.IsNotExist(err))

	result = cli.run("encrstr", "-t", "aws_kms", "--aws-kms-key-id", testKMSKey, "secret")
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "Error in encrypt data by AWS KMS")
	assert.Nil(t, result.log("Successfully encrypted"))
}
