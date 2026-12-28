package cmd

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/certonid/certonid/kmsauth"
	"github.com/certonid/certonid/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

const (
	testKMSAuthKey = "arn:aws:kms:eu-west-1:123456789012:key/auth"

	exampleConfig = `
certificates:
  example:
    public_key_path: ~/.ssh/id_ed25519.pub
    username: alice
    aws:
      region: eu-west-1
      function_name: CertonidFunction
`
	exampleCertPath = "~/.certonid_cache/example-cert.pub"
)

func readCert(t *testing.T, path string) *ssh.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	cert, err := genParseCertificate(data)
	require.NoError(t, err)
	return cert
}

func TestGencertFromConfig(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	publicKey := cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(exampleConfig)

	result := cli.run("gencert", "example")
	require.Equal(t, noExit, result.code, result.stdout)
	require.NotNil(t, result.log("Certificate generated and stored"))

	calls := aws.lambda()
	require.Len(t, calls, 1)
	assert.Equal(t, lambdaCall{
		Function:  "CertonidFunction",
		Region:    "eu-west-1",
		AccessKey: "DEFAULTKEY",
		Event: proto.AwsSignEvent{
			CertType:   "user",
			Key:        publicKey,
			Username:   "alice",
			ValidUntil: "30m",
		},
	}, calls[0])
	assert.Empty(t, aws.kms())

	// The certificate lands in the default cache, readable by the owner only.
	path := cli.path(exampleCertPath)
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
	cert := readCert(t, path)
	assert.Equal(t, []string{"alice"}, cert.ValidPrincipals)
	assert.WithinDuration(t, time.Now().Add(30*time.Minute), time.Unix(int64(cert.ValidBefore), 0), 10*time.Second)
	_, err = os.Stat(path + ".tmp")
	assert.True(t, os.IsNotExist(err))
}

func TestGencertUsesCachedCertificate(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(exampleConfig)

	require.Equal(t, noExit, cli.run("gencert", "example").code)
	first, err := os.ReadFile(cli.path(exampleCertPath))
	require.NoError(t, err)

	// A fresh certificate ends the command before the function is called.
	cached := cli.run("gencert", "example")
	assert.Equal(t, 0, cached.code)
	assert.NotNil(t, cached.log("Current certificate still valid. Exiting..."))
	assert.Len(t, aws.lambda(), 1)

	cached = cli.run("gencert", "--key-name", "example")
	assert.Equal(t, 0, cached.code)
	assert.Len(t, aws.lambda(), 1)

	refreshed := cli.run("gencert", "example", "--skip-cache")
	assert.Equal(t, noExit, refreshed.code)
	assert.Len(t, aws.lambda(), 2)
	second, err := os.ReadFile(cli.path(exampleCertPath))
	require.NoError(t, err)
	assert.NotEqual(t, first, second)
}

func TestGencertSkipCacheFromConfig(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(exampleConfig + "    skip_cache: true\n")

	require.Equal(t, noExit, cli.run("gencert", "example").code)
	require.Equal(t, noExit, cli.run("gencert", "example").code)
	assert.Len(t, aws.lambda(), 2)
}

// A certificate inside the clock skew window, or an unreadable one, is replaced.
func TestGencertReplacesStaleCertificate(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(exampleConfig + "    valid_until: 2m\n")

	require.Equal(t, noExit, cli.run("gencert", "example").code)
	require.Equal(t, noExit, cli.run("gencert", "example").code)
	calls := aws.lambda()
	require.Len(t, calls, 2)
	assert.Equal(t, "2m", calls[1].Event.ValidUntil)

	cli.writeFile(exampleCertPath, "not a certificate")
	require.Equal(t, noExit, cli.run("gencert", "example").code)
	assert.Len(t, aws.lambda(), 3)
	assert.Equal(t, []string{"alice"}, readCert(t, cli.path(exampleCertPath)).ValidPrincipals)
}

func TestGencertConfigPaths(t *testing.T) {
	cli := newCLI(t)
	newFakeAWS(t)
	cli.writeKeyPair("~/keys/work")
	cli.writeConfig(`
cache_path: ~/cache
certificates:
  cached:
    public_key_path: ~/keys/work.pub
    username: alice
    aws:
      function_name: CertonidFunction
  explicit:
    public_key_path: ~/keys/work.pub
    certificate_path: ~/keys/work-cert.pub
    username: alice
    aws:
      function_name: CertonidFunction
`)

	require.Equal(t, noExit, cli.run("gencert", "cached").code)
	assert.FileExists(t, cli.path("~/cache/cached-cert.pub"))

	require.Equal(t, noExit, cli.run("gencert", "explicit").code)
	assert.FileExists(t, cli.path("~/keys/work-cert.pub"))
}

func TestGencertFlagsOverrideConfig(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	cli.writeKeyPair("~/.ssh/id_ed25519")
	otherKey := cli.writeKeyPair("~/.ssh/other")
	cli.writeConfig(exampleConfig)

	result := cli.run("gencert", "example",
		"--public-key-path", "~/.ssh/other.pub",
		"--certificate-path", cli.path("~/certs/other-cert.pub"),
		"--username", "bob",
		"--valid-until", "10m",
		"--aws-lambda-region", "us-west-2",
		"--aws-lambda-func-name", "OtherFunction",
	)
	require.Equal(t, noExit, result.code, result.stdout)

	calls := aws.lambda()
	require.Len(t, calls, 1)
	assert.Equal(t, "OtherFunction", calls[0].Function)
	assert.Equal(t, "us-west-2", calls[0].Region)
	assert.Equal(t, proto.AwsSignEvent{CertType: "user", Key: otherKey, Username: "bob", ValidUntil: "10m"}, calls[0].Event)
	assert.Equal(t, []string{"bob"}, readCert(t, cli.path("~/certs/other-cert.pub")).ValidPrincipals)
	_, err := os.Stat(cli.path(exampleCertPath))
	assert.True(t, os.IsNotExist(err))
}

// Everything can be passed as flags, without a config file.
func TestGencertWithFlagsOnly(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	publicKey := cli.writeKeyPair("~/.ssh/id_ed25519")

	result := cli.run("gencert",
		"-p", cli.path("~/.ssh/id_ed25519.pub"),
		"-o", cli.path("~/.ssh/id_ed25519-cert.pub"),
		"-u", "alice",
		"--aws-lambda-func-name", "CertonidFunction",
	)
	require.Equal(t, noExit, result.code, result.stdout)

	calls := aws.lambda()
	require.Len(t, calls, 1)
	assert.Equal(t, "CertonidFunction", calls[0].Function)
	assert.Equal(t, "us-east-1", calls[0].Region)
	assert.Equal(t, proto.AwsSignEvent{CertType: "user", Key: publicKey, Username: "alice", ValidUntil: "30m"}, calls[0].Event)
	assert.Equal(t, []string{"alice"}, readCert(t, cli.path("~/.ssh/id_ed25519-cert.pub")).ValidPrincipals)
}

func TestGencertHostCertificate(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	cli.writeKeyPair("~/host/ssh_host_ed25519_key")
	cli.writeConfig(`
certificates:
  host:
    public_key_path: ~/host/ssh_host_ed25519_key.pub
    hostnames: a.example.com,b.example.com
    valid_until: 12h
    aws:
      function_name: CertonidFunction
      kmsauth:
        key_id: ` + testKMSAuthKey + `
        service_id: certonid
`)

	result := cli.run("gencert", "host", "--type", "HOST")
	require.Equal(t, noExit, result.code, result.stdout)

	calls := aws.lambda()
	require.Len(t, calls, 1)
	assert.Equal(t, "host", calls[0].Event.CertType)
	assert.Equal(t, "a.example.com,b.example.com", calls[0].Event.Hostnames)
	assert.Equal(t, "12h", calls[0].Event.ValidUntil)
	// Host certificates never carry a KMSAuth token.
	assert.Empty(t, calls[0].Event.KMSAuthToken)
	assert.Empty(t, aws.kms())

	cert := readCert(t, cli.path("~/.certonid_cache/host-cert.pub"))
	assert.Equal(t, uint32(ssh.HostCert), cert.CertType)
	assert.Equal(t, []string{"a.example.com", "b.example.com"}, cert.ValidPrincipals)
}

func TestGencertWithKMSAuth(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(exampleConfig + `      kmsauth:
        key_id: ` + testKMSAuthKey + `
        service_id: certonid
        valid_until: 1h
`)

	result := cli.run("gencert", "example")
	require.Equal(t, noExit, result.code, result.stdout)

	// The token is encrypted for this user and this service only.
	kmsCalls := aws.kms()
	require.Len(t, kmsCalls, 1)
	assert.Equal(t, "Encrypt", kmsCalls[0].Operation)
	assert.Equal(t, "eu-west-1", kmsCalls[0].Region)
	assert.Equal(t, testKMSAuthKey, kmsCalls[0].KeyID)
	assert.Equal(t, map[string]string{"from": "alice", "to": "certonid", "user_type": "user"}, kmsCalls[0].Context)
	token := &kmsauth.Token{}
	require.NoError(t, json.Unmarshal(kmsCalls[0].Plaintext, token))
	assert.Equal(t, time.Hour, token.NotAfter.Sub(token.NotBefore.Time))
	assert.NoError(t, token.IsValid(time.Hour))

	// The function receives exactly what KMS returned.
	calls := aws.lambda()
	require.Len(t, calls, 1)
	sealed := base64.StdEncoding.EncodeToString(append([]byte(sealedPrefix), kmsCalls[0].Plaintext...))
	assert.Equal(t, sealed, calls[0].Event.KMSAuthToken)

	cache := cli.path("~/.certonid_cache/example-kmsauth.json")
	info, err := os.Stat(cache)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

	// A new certificate reuses the cached token.
	require.Equal(t, noExit, cli.run("gencert", "example", "--skip-cache").code)
	assert.Len(t, aws.kms(), 1)
	calls = aws.lambda()
	require.Len(t, calls, 2)
	assert.Equal(t, sealed, calls[1].Event.KMSAuthToken)

	// Another user does not get alice's cached token.
	require.Equal(t, noExit, cli.run("gencert", "example", "--skip-cache", "-u", "bob").code)
	kmsCalls = aws.kms()
	require.Len(t, kmsCalls, 2)
	assert.Equal(t, "bob", kmsCalls[1].Context["from"])
}

func TestGencertKMSAuthFromFlags(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	cli.writeKeyPair("~/.ssh/id_ed25519")

	result := cli.run("gencert",
		"-p", cli.path("~/.ssh/id_ed25519.pub"),
		"-o", cli.path("~/.ssh/id_ed25519-cert.pub"),
		"-u", "alice",
		"--aws-lambda-func-name", "CertonidFunction",
		"--kmsauth-key-id", testKMSAuthKey,
		"--kmsauth-service-id", "certonid",
	)
	require.Equal(t, noExit, result.code, result.stdout)

	kmsCalls := aws.kms()
	require.Len(t, kmsCalls, 1)
	token := &kmsauth.Token{}
	require.NoError(t, json.Unmarshal(kmsCalls[0].Plaintext, token))
	assert.Equal(t, 30*time.Minute, token.NotAfter.Sub(token.NotBefore.Time))
	calls := aws.lambda()
	require.Len(t, calls, 1)
	assert.NotEmpty(t, calls[0].Event.KMSAuthToken)

	// Without a key name there is no token cache, and nothing is left behind.
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	for _, entry := range entries {
		assert.False(t, strings.HasSuffix(entry.Name(), ".tmp"), entry.Name())
	}
}

func TestGencertKMSAuthErrors(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(exampleConfig + `      kmsauth:
        key_id: ` + testKMSAuthKey + `
        service_id: certonid
`)

	result := cli.run("gencert", "example", "--kmsauth-token-ttl", "soon")
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "Invalid KMSAuth ValidUntil value")

	aws.failKMS = true
	result = cli.run("gencert", "example")
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "Error to generate kmsauth token")
	// Without a token the function is not called at all.
	assert.Empty(t, aws.lambda())
}

func TestGencertValidation(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(exampleConfig + `  nokey:
    username: alice
    aws:
      function_name: CertonidFunction
  nofunction:
    public_key_path: ~/.ssh/id_ed25519.pub
    username: alice
`)
	publicKey := cli.path("~/.ssh/id_ed25519.pub")
	certPath := cli.path("~/cert.pub")

	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "no options", args: []string{"gencert"}, want: "You need to provide public key for key sign"},
		{name: "unknown key name", args: []string{"gencert", "missing"}, want: "You need to provide public key for key sign"},
		{name: "config without public key", args: []string{"gencert", "nokey"}, want: "You need to provide public key for key sign"},
		{name: "no certificate path", args: []string{"gencert", "-p", publicKey, "-u", "alice"}, want: "You need to provide certificate path"},
		{name: "user certificate without username", args: []string{"gencert", "-p", publicKey, "-o", certPath}, want: "You must provide a username for the user certificate"},
		{name: "host certificate without hostnames", args: []string{"gencert", "-p", publicKey, "-o", certPath, "-t", "host"}, want: "You must provide hostnames for the host certificate"},
		{name: "public key does not exist", args: []string{"gencert", "example", "-p", cli.path("~/missing.pub")}, want: "Error to read public key"},
		{name: "no function name", args: []string{"gencert", "nofunction"}, want: "You need to provide AWS Lambda function name"},
		{name: "unknown flag", args: []string{"gencert", "example", "--nope"}, want: "unknown flag"},
		{name: "runner that is not implemented", args: []string{"gencert", "example", "--runner", "gcloud"}, want: "Runner gcloud is not implemented yet"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := cli.run(tt.args...)
			assert.Equal(t, 1, result.code)
			assert.Contains(t, result.errors(), tt.want)
		})
	}
	assert.Empty(t, aws.lambda())
	_, err := os.Stat(certPath)
	assert.True(t, os.IsNotExist(err))
}

func TestGencertFunctionFailures(t *testing.T) {
	tests := []struct {
		name  string
		reply lambdaReply
		want  string
	}{
		{
			name:  "function is missing",
			reply: lambdaReply{status: http.StatusNotFound, body: `{"Message":"Function not found","Type":"User"}`},
			want:  "Error to invoke AWS Lambda function",
		},
		{
			name:  "function rejects the request",
			reply: lambdaReply{status: http.StatusOK, functionError: "Unhandled", body: `{"errorMessage":"Need to provide KMSAuth token to get certificate","errorType":"errorString"}`},
			want:  "Function not return cert in result",
		},
		{
			name:  "function answers with something else",
			reply: lambdaReply{status: http.StatusOK, body: `not json`},
			want:  "Error to unmarshal data from json",
		},
		{
			name:  "function returns a broken certificate",
			reply: lambdaReply{status: http.StatusOK, body: `{"cert":"not a certificate"}`},
			want:  "Could not parse cert",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cli := newCLI(t)
			aws := newFakeAWS(t)
			aws.respond = func(lambdaCall) *lambdaReply { return &tt.reply }
			cli.writeKeyPair("~/.ssh/id_ed25519")
			cli.writeConfig(exampleConfig)

			result := cli.run("gencert", "example")
			assert.Equal(t, 1, result.code)
			assert.Contains(t, result.errors(), tt.want)
			assert.Len(t, aws.lambda(), 1)
		})
	}
}

const failoverConfig = exampleConfig + `    failover:
    - region: eu-central-1
    - region: ap-south-1
      function_name: BackupFunction
`

func TestGencertFailover(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	failing := map[string]bool{"eu-west-1": true, "eu-central-1": true}
	aws.respond = func(call lambdaCall) *lambdaReply {
		if failing[call.Region] {
			return &lambdaReply{status: http.StatusNotFound, body: `{"Message":"Function not found"}`}
		}
		return nil
	}
	cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(failoverConfig)

	result := cli.run("gencert", "example")
	require.Equal(t, noExit, result.code, result.stdout)
	assert.NotNil(t, result.log("Error to generate certificate. Switching to failover"))
	assert.NotNil(t, result.log("Failover successfully generate certificate"))

	// Each variant inherits what it does not override.
	var tried []string
	for _, call := range aws.lambda() {
		tried = append(tried, call.Function+"@"+call.Region)
		assert.Equal(t, "alice", call.Event.Username)
	}
	assert.Equal(t, []string{"CertonidFunction@eu-west-1", "CertonidFunction@eu-central-1", "BackupFunction@ap-south-1"}, tried)
	assert.Equal(t, []string{"alice"}, readCert(t, cli.path(exampleCertPath)).ValidPrincipals)
}

// A failover variant may be the only place that names a function.
func TestGencertFailoverWithOwnFunctionName(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(`
certificates:
  example:
    public_key_path: ~/.ssh/id_ed25519.pub
    username: alice
    failover:
    - region: ap-south-1
      function_name: BackupFunction
`)

	result := cli.run("gencert", "example")
	require.Equal(t, noExit, result.code, result.stdout)
	calls := aws.lambda()
	require.Len(t, calls, 1)
	assert.Equal(t, "BackupFunction", calls[0].Function)
	assert.Equal(t, "ap-south-1", calls[0].Region)
}

func TestGencertFailoverStopsAtFirstSuccess(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	aws.respond = func(call lambdaCall) *lambdaReply {
		if call.Region == "eu-west-1" {
			return &lambdaReply{status: http.StatusNotFound, body: `{"Message":"Function not found"}`}
		}
		return nil
	}
	cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(failoverConfig)

	require.Equal(t, noExit, cli.run("gencert", "example").code)
	assert.Len(t, aws.lambda(), 2)
}

func TestGencertFailoverExhausted(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	aws.respond = func(lambdaCall) *lambdaReply {
		return &lambdaReply{status: http.StatusNotFound, body: `{"Message":"Function not found"}`}
	}
	cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(failoverConfig)

	result := cli.run("gencert", "example")
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "Error to invoke AWS Lambda function")
	assert.Len(t, aws.lambda(), 3)
	_, err := os.Stat(cli.path(exampleCertPath))
	assert.True(t, os.IsNotExist(err))
}

// A failover variant can use its own AWS profile and its own KMSAuth key.
func TestGencertFailoverWithOwnProfileAndKMSAuth(t *testing.T) {
	cli := newCLI(t)
	aws := newFakeAWS(t)
	aws.respond = func(call lambdaCall) *lambdaReply {
		if call.Region == "eu-west-1" {
			return &lambdaReply{status: http.StatusNotFound, body: `{"Message":"Function not found"}`}
		}
		return nil
	}
	cli.useAWSProfile("backup", "BACKUPKEY", "ap-south-1")
	cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(exampleConfig + `      kmsauth:
        key_id: ` + testKMSAuthKey + `
        service_id: certonid
    failover:
    - region: ap-south-1
      profile: backup
      kmsauth:
        key_id: arn:aws:kms:ap-south-1:123456789012:key/backup
        service_id: certonid-backup
        valid_until: 10m
`)

	result := cli.run("gencert", "example")
	require.Equal(t, noExit, result.code, result.stdout)

	kmsCalls := aws.kms()
	require.Len(t, kmsCalls, 2)
	assert.Equal(t, testKMSAuthKey, kmsCalls[0].KeyID)
	assert.Equal(t, "DEFAULTKEY", kmsCalls[0].AccessKey)
	assert.Equal(t, "arn:aws:kms:ap-south-1:123456789012:key/backup", kmsCalls[1].KeyID)
	assert.Equal(t, "ap-south-1", kmsCalls[1].Region)
	assert.Equal(t, "BACKUPKEY", kmsCalls[1].AccessKey)
	assert.Equal(t, map[string]string{"from": "alice", "to": "certonid-backup", "user_type": "user"}, kmsCalls[1].Context)
	token := &kmsauth.Token{}
	require.NoError(t, json.Unmarshal(kmsCalls[1].Plaintext, token))
	assert.Equal(t, 10*time.Minute, token.NotAfter.Sub(token.NotBefore.Time))

	calls := aws.lambda()
	require.Len(t, calls, 2)
	assert.Equal(t, "BACKUPKEY", calls[1].AccessKey)
	// The failover request carries the failover token, not the primary one.
	sealed := base64.StdEncoding.EncodeToString(append([]byte(sealedPrefix), kmsCalls[1].Plaintext...))
	assert.Equal(t, sealed, calls[1].Event.KMSAuthToken)
	assert.NotEqual(t, calls[0].Event.KMSAuthToken, calls[1].Event.KMSAuthToken)
}
