package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// loadConfig runs InitConfig against a config file and restores global state afterwards.
func loadConfig(t *testing.T, path string) {
	t.Helper()
	level, logger := zerolog.GlobalLevel(), log.Logger
	viper.Reset()
	t.Cleanup(func() {
		viper.Reset()
		zerolog.SetGlobalLevel(level)
		log.Logger = logger
	})
	t.Setenv("CERTONID_CONFIG", path)
	InitConfig()
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "certonid.yml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0600))
	return path
}

func TestInitConfigDefaults(t *testing.T) {
	loadConfig(t, writeConfig(t, "ca:\n  path: /etc/certonid/ca.pem\n"))

	assert.Equal(t, "/etc/certonid/ca.pem", viper.GetString("ca.path"))
	assert.Equal(t, "file", viper.GetString("ca.storage"))
	assert.Equal(t, "symmetric", viper.GetString("ca.passphrase.encryption"))
	assert.Equal(t, "24h", viper.GetString("certificates.user.max_valid_until"))
	assert.Equal(t, "24h", viper.GetString("certificates.host.max_valid_until"))
	assert.Empty(t, viper.GetStringSlice("certificates.user.additional_principals"))
	assert.Empty(t, viper.GetStringSlice("certificates.host.critical_options"))
	assert.Equal(t, "urandom", viper.GetString("certificates.random_seed.source"))
	assert.Equal(t, "24h", viper.GetString("kmsauth.max_valid_until"))
	assert.Equal(t, zerolog.InfoLevel, zerolog.GlobalLevel())

	// Defaults alone must not look like a configured KMSAuth or KMS CA.
	assert.False(t, viper.IsSet("kmsauth.key_id"))
	assert.False(t, viper.IsSet("kmsauth.service_id"))
	assert.False(t, viper.IsSet("ca.kms.key_id"))
}

func TestInitConfigFromFileAndEnvironment(t *testing.T) {
	t.Setenv("CERTONID_KMSAUTH_SERVICE_ID", "from-env")
	t.Setenv("CERTONID_CA_KMS_REGION", "eu-west-1")
	loadConfig(t, writeConfig(t, `
ca:
  storage: aws_kms
  kms:
    key_id: arn:aws:kms:us-east-2:123456789012:key/ca
kmsauth:
  key_id: arn:aws:kms:us-east-2:123456789012:key/auth
  service_id: from-file
certificates:
  user:
    max_valid_until: 1h
    additional_principals:
      - ubuntu
logger:
  level: debug
  format: json
`))

	assert.Equal(t, "aws_kms", viper.GetString("ca.storage"))
	assert.Equal(t, "arn:aws:kms:us-east-2:123456789012:key/ca", viper.GetString("ca.kms.key_id"))
	assert.Equal(t, "1h", viper.GetString("certificates.user.max_valid_until"))
	assert.Equal(t, []string{"ubuntu"}, viper.GetStringSlice("certificates.user.additional_principals"))
	assert.Equal(t, zerolog.DebugLevel, zerolog.GlobalLevel())

	// CERTONID_* variables override the file and can add keys it lacks.
	assert.Equal(t, "from-env", viper.GetString("kmsauth.service_id"))
	assert.True(t, viper.IsSet("ca.kms.region"))
	assert.Equal(t, "eu-west-1", viper.GetString("ca.kms.region"))
}

func TestInitConfigInvalidLogLevel(t *testing.T) {
	loadConfig(t, writeConfig(t, "logger:\n  level: chatty\n"))
	assert.Equal(t, zerolog.InfoLevel, zerolog.GlobalLevel())
}

// The shipped example must stay loadable and use the keys the code reads.
func TestExampleConfig(t *testing.T) {
	loadConfig(t, filepath.Join("..", "certonid.example.yml"))

	assert.Equal(t, "file", viper.GetString("ca.storage"))
	assert.Equal(t, "aws_kms", viper.GetString("ca.passphrase.encryption"))
	assert.Equal(t, "168h", viper.GetString("certificates.user.max_valid_until"))
	assert.Contains(t, viper.GetStringSlice("certificates.user.critical_options"), "source-address 0.0.0.0/0")
	assert.Equal(t, "urandom", viper.GetString("certificates.random_seed.source"))
	assert.True(t, viper.IsSet("logger.level"))
	assert.False(t, viper.IsSet("logging"))
}
