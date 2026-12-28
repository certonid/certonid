package cmd

import (
	"crypto/rand"
	"crypto/rsa"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// startAgent serves an in-memory ssh-agent on SSH_AUTH_SOCK.
func startAgent(t *testing.T) agent.Agent {
	t.Helper()
	// Unix socket paths are short, so do not nest this under t.TempDir().
	dir, err := os.MkdirTemp("", "agent")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	listener, err := net.Listen("unix", filepath.Join(dir, "agent.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	keyring := agent.NewKeyring()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = agent.ServeAgent(keyring, conn)
			}()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", listener.Addr().String())
	return keyring
}

// testCertificate returns a certificate for a key nobody holds.
func testCertificate(t *testing.T, validFor time.Duration) *ssh.Certificate {
	t.Helper()
	cert, err := genParseCertificate(generateTestCertificate(t, uint64(time.Now().Add(validFor).Unix())))
	require.NoError(t, err)
	return cert
}

// certificateFor signs the given public key line with a throwaway CA.
func certificateFor(t *testing.T, publicKey string, validFor time.Duration) *ssh.Certificate {
	t.Helper()
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	require.NoError(t, err)
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ca, err := ssh.NewSignerFromKey(caKey)
	require.NoError(t, err)
	cert := &ssh.Certificate{
		CertType:    ssh.UserCert,
		Key:         key,
		KeyId:       "test-cert",
		ValidBefore: uint64(time.Now().Add(validFor).Unix()),
	}
	require.NoError(t, cert.SignCert(rand.Reader, ca))
	return cert
}

func TestGencertAddsCertificateToAgent(t *testing.T) {
	cli := newCLI(t)
	newFakeAWS(t)
	keyring := startAgent(t)
	cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(exampleConfig + "    add_to_ssh_agent: ~/.ssh/id_ed25519\n")

	result := cli.run("gencert", "example")
	require.Equal(t, noExit, result.code, result.stdout)
	require.NotNil(t, result.log("Cetificate successfully added to ssh-agent"), result.stdout)

	keys, err := keyring.List()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, ssh.CertAlgoED25519v01, keys[0].Format)
	assert.True(t, strings.HasPrefix(keys[0].Comment, "alice_test [Expires "), keys[0].Comment)
	stored := readCert(t, cli.path(exampleCertPath))
	assert.Equal(t, stored.Marshal(), keys[0].Blob)

	// The agent can sign with the private key that belongs to the certificate.
	signers, err := keyring.Signers()
	require.NoError(t, err)
	require.Len(t, signers, 1)
	signature, err := signers[0].Sign(rand.Reader, []byte("challenge"))
	require.NoError(t, err)
	assert.NoError(t, stored.Key.Verify([]byte("challenge"), signature))

	// A cached certificate is offered to the agent again, for example after a restart.
	require.NoError(t, keyring.RemoveAll())
	cached := cli.run("gencert", "example")
	assert.Equal(t, 0, cached.code)
	keys, err = keyring.List()
	require.NoError(t, err)
	assert.Len(t, keys, 1)
}

func TestGencertAgentFromFlag(t *testing.T) {
	cli := newCLI(t)
	newFakeAWS(t)
	keyring := startAgent(t)
	cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(exampleConfig)

	require.Equal(t, noExit, cli.run("gencert", "example", "--add-to-ssh-agent", cli.path("~/.ssh/id_ed25519")).code)
	keys, err := keyring.List()
	require.NoError(t, err)
	assert.Len(t, keys, 1)
}

// The certificate is still issued and stored when the agent cannot take it.
func TestGencertWithoutRunningAgent(t *testing.T) {
	cli := newCLI(t)
	newFakeAWS(t)
	cli.writeKeyPair("~/.ssh/id_ed25519")
	cli.writeConfig(exampleConfig + "    add_to_ssh_agent: ~/.ssh/id_ed25519\n")

	result := cli.run("gencert", "example")
	assert.Equal(t, noExit, result.code)
	warning := result.log("Failed to add certificate to ssh-agent")
	require.NotNil(t, warning, result.stdout)
	assert.Equal(t, "SSH_AUTH_SOCK environment variable empty", warning["error"])
	assert.FileExists(t, cli.path(exampleCertPath))
}

func TestAddCertToAgentErrors(t *testing.T) {
	cli := newCLI(t)
	cli.writeKeyPair("~/.ssh/id_ed25519")
	privateKey := cli.path("~/.ssh/id_ed25519")
	notAKey := cli.writeFile("~/.ssh/garbage", "not a private key")
	deadSocket := filepath.Join(cli.home, "dead.sock")

	tests := []struct {
		name     string
		key      string
		socket   string
		validFor time.Duration
		want     string
	}{
		{name: "private key is missing", key: cli.path("~/.ssh/missing"), validFor: time.Hour, want: "Could not read private key"},
		{name: "file is not a private key", key: notAKey, validFor: time.Hour, want: "Could not parse private key"},
		{name: "no agent socket", key: privateKey, validFor: time.Hour, want: "SSH_AUTH_SOCK environment variable empty"},
		{name: "agent is not listening", key: privateKey, socket: deadSocket, validFor: time.Hour, want: "ssh-agent is not working on SSH_AUTH_SOCK socket"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SSH_AUTH_SOCK", tt.socket)
			genAddToSSHAgent = tt.key
			err := genAddCertToAgent(testCertificate(t, tt.validFor))
			require.ErrorContains(t, err, tt.want)
			assert.NotContains(t, err.Error(), "%!w")
		})
	}
}

func TestAddExpiredCertToAgent(t *testing.T) {
	cli := newCLI(t)
	keyring := startAgent(t)
	publicKey := cli.writeKeyPair("~/.ssh/id_ed25519")
	genAddToSSHAgent = "~/.ssh/id_ed25519"

	err := genAddCertToAgent(certificateFor(t, publicKey, -time.Minute))
	assert.ErrorContains(t, err, "Certificate is already expired")
	keys, err := keyring.List()
	require.NoError(t, err)
	assert.Empty(t, keys)
}

// The agent drops the certificate on its own once it expires.
func TestAgentKeyLifetimeFollowsCertificate(t *testing.T) {
	cli := newCLI(t)
	keyring := startAgent(t)
	publicKey := cli.writeKeyPair("~/.ssh/id_ed25519")
	genAddToSSHAgent = "~/.ssh/id_ed25519"

	require.NoError(t, genAddCertToAgent(certificateFor(t, publicKey, 2*time.Second)))
	keys, err := keyring.List()
	require.NoError(t, err)
	require.Len(t, keys, 1)

	assert.Eventually(t, func() bool {
		keys, err := keyring.List()
		return err == nil && len(keys) == 0
	}, 5*time.Second, 100*time.Millisecond)
}

// A certificate issued for another key must not be attached to this private key.
func TestAddCertForAnotherKeyToAgent(t *testing.T) {
	cli := newCLI(t)
	keyring := startAgent(t)
	cli.writeKeyPair("~/.ssh/id_ed25519")
	genAddToSSHAgent = "~/.ssh/id_ed25519"

	err := genAddCertToAgent(testCertificate(t, time.Hour))
	assert.ErrorContains(t, err, "Unable to add cert to ssh agent")
	keys, err := keyring.List()
	require.NoError(t, err)
	assert.Empty(t, keys)
}

func TestParseCertificateRejectsPlainKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	public, err := ssh.NewPublicKey(&key.PublicKey)
	require.NoError(t, err)

	_, err = genParseCertificate(ssh.MarshalAuthorizedKey(public))
	require.ErrorContains(t, err, "Bytes do not correspond to an ssh certificate")
	assert.NotContains(t, err.Error(), "%!w")
}

func TestStoreCertAtFile(t *testing.T) {
	cli := newCLI(t)
	path := filepath.Join(cli.home, "nested", "dir", "cert.pub")

	require.NoError(t, genStoreCertAtFile(path, []byte("first")))
	require.NoError(t, genStoreCertAtFile(path, []byte("second")))
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "second", string(data))
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

	// A leftover temporary file from an interrupted run is not overwritten silently.
	require.NoError(t, os.WriteFile(path+".tmp", []byte("stale"), 0600))
	assert.Error(t, genStoreCertAtFile(path, []byte("third")))
}
