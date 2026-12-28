package cmd

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/certonid/certonid/proto"
	"github.com/certonid/certonid/utils"
	homedir "github.com/mitchellh/go-homedir"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// exitCode is what the replaced exit function panics with.
type exitCode int

// noExit is the code of a command that returned without ending the process.
const noExit = -1

// cliEnv runs the CLI in-process with its own home directory and AWS settings.
type cliEnv struct {
	t    *testing.T
	home string
}

type cliResult struct {
	code   int
	stdout string
	logs   []map[string]any
}

// log returns the first log entry with the given message.
func (r cliResult) log(message string) map[string]any {
	for _, entry := range r.logs {
		if entry["message"] == message {
			return entry
		}
	}
	return nil
}

// errors returns everything logged at error level, as one string.
func (r cliResult) errors() string {
	var out []string
	for _, entry := range r.logs {
		if entry["level"] == "error" {
			out = append(out, fmt.Sprint(entry["message"], " ", entry["error"]))
		}
	}
	return strings.Join(out, "\n")
}

func newCLI(t *testing.T) *cliEnv {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CERTONID_LOGGER_FORMAT", "json")
	t.Setenv("SSH_AUTH_SOCK", "")
	// Keep the AWS SDK away from the developer's own settings.
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(home, "aws-config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(home, "aws-credentials"))
	t.Setenv("AWS_ACCESS_KEY_ID", "DEFAULTKEY")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")

	previousExit, previousLogger, previousLevel := exit, log.Logger, zerolog.GlobalLevel()
	previousHomeCache := homedir.DisableCache
	homedir.DisableCache = true
	exit = func(code int) { panic(exitCode(code)) }
	t.Cleanup(func() {
		exit, log.Logger = previousExit, previousLogger
		zerolog.SetGlobalLevel(previousLevel)
		homedir.DisableCache = previousHomeCache
		resetCLIState()
	})
	return &cliEnv{t: t, home: home}
}

// resetCLIState clears what a previous command line left in package globals.
func resetCLIState() {
	viper.Reset()
	genFailoverVariants = nil
	resetFlags(rootCmd)
}

func resetFlags(cmd *cobra.Command) {
	reset := func(flag *pflag.Flag) {
		_ = flag.Value.Set(flag.DefValue)
		flag.Changed = false
	}
	cmd.Flags().VisitAll(reset)
	cmd.PersistentFlags().VisitAll(reset)
	for _, child := range cmd.Commands() {
		resetFlags(child)
	}
}

// run executes one command line and captures its exit code, stdout and JSON logs.
func (c *cliEnv) run(args ...string) cliResult {
	c.t.Helper()
	resetCLIState()

	out, err := os.CreateTemp(c.t.TempDir(), "stdout")
	require.NoError(c.t, err)
	stdout := os.Stdout
	os.Stdout = out
	log.Logger = zerolog.New(out)

	result := cliResult{code: noExit}
	func() {
		defer func() {
			os.Stdout = stdout
			if recovered := recover(); recovered != nil {
				code, ok := recovered.(exitCode)
				if !ok {
					panic(recovered)
				}
				result.code = int(code)
			}
		}()
		rootCmd.SetArgs(args)
		Execute()
	}()

	require.NoError(c.t, out.Close())
	data, err := os.ReadFile(out.Name())
	require.NoError(c.t, err)
	result.stdout = string(data)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 1024*1024), 1024*1024)
	for scanner.Scan() {
		var entry map[string]any
		if json.Unmarshal(scanner.Bytes(), &entry) == nil {
			result.logs = append(result.logs, entry)
		}
	}
	return result
}

// path resolves a ~/ path inside the test home directory.
func (c *cliEnv) path(name string) string {
	return filepath.Join(c.home, strings.TrimPrefix(name, "~/"))
}

func (c *cliEnv) writeFile(name, content string) string {
	c.t.Helper()
	path := c.path(name)
	require.NoError(c.t, os.MkdirAll(filepath.Dir(path), 0700))
	require.NoError(c.t, os.WriteFile(path, []byte(content), 0600))
	return path
}

// writeConfig stores the CLI config at its default location, ~/.certonid.yml.
func (c *cliEnv) writeConfig(content string) string {
	return c.writeFile("~/.certonid.yml", content)
}

// writeKeyPair stores an Ed25519 key pair and returns the public key line.
func (c *cliEnv) writeKeyPair(privatePath string) string {
	c.t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(c.t, err)
	block, err := ssh.MarshalPrivateKey(private, "test key")
	require.NoError(c.t, err)
	c.writeFile(privatePath, string(pem.EncodeToMemory(block)))
	sshPublic, err := ssh.NewPublicKey(public)
	require.NoError(c.t, err)
	line := string(ssh.MarshalAuthorizedKey(sshPublic))
	c.writeFile(privatePath+".pub", line)
	return line
}

// useAWSProfile defines a named AWS profile with its own access key and region.
func (c *cliEnv) useAWSProfile(name, accessKey, region string) {
	c.writeFile("~/aws-config", fmt.Sprintf("[profile %s]\nregion = %s\n", name, region))
	c.writeFile("~/aws-credentials", fmt.Sprintf("[%s]\naws_access_key_id = %s\naws_secret_access_key = secret\n", name, accessKey))
}

type lambdaCall struct {
	Function  string
	Region    string
	AccessKey string
	Event     proto.AwsSignEvent
}

type kmsCall struct {
	Operation string
	Region    string
	AccessKey string
	KeyID     string
	Context   map[string]string
	Plaintext []byte
}

// lambdaReply replaces the default answer of the fake Lambda function.
type lambdaReply struct {
	status        int
	functionError string
	body          string
}

// fakeAWS serves Lambda Invoke and KMS Encrypt/Decrypt for the AWS SDK. The
// Lambda function signs the requested certificate with a throwaway CA.
type fakeAWS struct {
	t  *testing.T
	ca ssh.Signer

	mu          sync.Mutex
	lambdaCalls []lambdaCall
	kmsCalls    []kmsCall
	// respond can return a reply to override the signed certificate.
	respond func(call lambdaCall) *lambdaReply
	// failKMS makes every KMS request fail.
	failKMS bool
}

const sealedPrefix = "sealed:"

var credentialScope = regexp.MustCompile(`Credential=([^/]+)/[^/]+/([^/]+)/`)

func newFakeAWS(t *testing.T) *fakeAWS {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ca, err := ssh.NewSignerFromKey(private)
	require.NoError(t, err)
	fake := &fakeAWS{t: t, ca: ca}
	server := httptest.NewServer(http.HandlerFunc(fake.serve))
	t.Cleanup(server.Close)
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	return fake
}

func (f *fakeAWS) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var accessKey, region string
	if scope := credentialScope.FindStringSubmatch(r.Header.Get("Authorization")); scope != nil {
		accessKey, region = scope[1], scope[2]
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		f.t.Error(err)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/2015-03-31/functions/") {
		f.serveLambda(w, r, body, accessKey, region)
		return
	}
	f.serveKMS(w, r, body, accessKey, region)
}

func (f *fakeAWS) serveLambda(w http.ResponseWriter, r *http.Request, body []byte, accessKey, region string) {
	parts := strings.Split(r.URL.Path, "/")
	call := lambdaCall{Function: parts[3], Region: region, AccessKey: accessKey}
	if err := json.Unmarshal(body, &call.Event); err != nil {
		f.t.Error(err)
	}
	f.lambdaCalls = append(f.lambdaCalls, call)

	reply := &lambdaReply{status: http.StatusOK}
	if custom := f.respondTo(call); custom != nil {
		reply = custom
	} else if cert, err := f.sign(call.Event); err != nil {
		reply.functionError = "Unhandled"
		reply.body = fmt.Sprintf(`{"errorMessage":%q,"errorType":"errorString"}`, err.Error())
	} else {
		payload, _ := json.Marshal(proto.AwsSignResponse{Cert: cert})
		reply.body = string(payload)
	}
	if reply.functionError != "" {
		w.Header().Set("X-Amz-Function-Error", reply.functionError)
	}
	if reply.status >= 400 {
		w.Header().Set("X-Amzn-Errortype", "ResourceNotFoundException")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(reply.status)
	_, _ = w.Write([]byte(reply.body))
}

func (f *fakeAWS) respondTo(call lambdaCall) *lambdaReply {
	if f.respond == nil {
		return nil
	}
	return f.respond(call)
}

// sign issues the certificate the way the serverless function would.
func (f *fakeAWS) sign(event proto.AwsSignEvent) (string, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(event.Key))
	if err != nil {
		return "", fmt.Errorf("Error to parse public key: %w", err)
	}
	ttl, err := time.ParseDuration(event.ValidUntil)
	if err != nil {
		return "", fmt.Errorf("Invalid ValidUntil value: %w", err)
	}
	cert := &ssh.Certificate{
		CertType:        ssh.UserCert,
		Key:             key,
		KeyId:           event.Username + "_test",
		ValidPrincipals: []string{event.Username},
		ValidAfter:      uint64(time.Now().Add(-utils.TimeSkew).Unix()),
		ValidBefore:     uint64(time.Now().Add(ttl).Unix()),
	}
	if event.CertType == utils.HostCertType {
		cert.CertType = ssh.HostCert
		cert.KeyId = event.Hostnames + "_test"
		cert.ValidPrincipals = strings.Split(event.Hostnames, ",")
	}
	if err := cert.SignCert(rand.Reader, f.ca); err != nil {
		return "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))), nil
}

func (f *fakeAWS) serveKMS(w http.ResponseWriter, r *http.Request, body []byte, accessKey, region string) {
	var in struct {
		KeyID             string `json:"KeyId"`
		Plaintext         []byte
		CiphertextBlob    []byte
		EncryptionContext map[string]string
	}
	if err := json.Unmarshal(body, &in); err != nil {
		f.t.Error(err)
	}
	call := kmsCall{
		Operation: strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService."),
		Region:    region,
		AccessKey: accessKey,
		KeyID:     in.KeyID,
		Context:   in.EncryptionContext,
		Plaintext: in.Plaintext,
	}
	f.kmsCalls = append(f.kmsCalls, call)

	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	var out any
	switch {
	case f.failKMS:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"__type":"DisabledException","message":"key is disabled"}`))
		return
	case call.Operation == "Encrypt":
		out = map[string]any{"KeyId": in.KeyID, "CiphertextBlob": append([]byte(sealedPrefix), in.Plaintext...)}
	case call.Operation == "Decrypt" && bytes.HasPrefix(in.CiphertextBlob, []byte(sealedPrefix)):
		out = map[string]any{"KeyId": "test", "Plaintext": bytes.TrimPrefix(in.CiphertextBlob, []byte(sealedPrefix))}
	default:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"__type":"InvalidCiphertextException","message":"cannot decrypt"}`))
		return
	}
	if err := json.NewEncoder(w).Encode(out); err != nil {
		f.t.Error(err)
	}
}

func (f *fakeAWS) lambda() []lambdaCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]lambdaCall(nil), f.lambdaCalls...)
}

func (f *fakeAWS) kms() []kmsCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]kmsCall(nil), f.kmsCalls...)
}
