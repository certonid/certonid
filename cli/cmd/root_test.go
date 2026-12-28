package cmd

import (
	"os"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRootShowsHelpWithoutCommand(t *testing.T) {
	cli := newCLI(t)
	result := cli.run()
	assert.Equal(t, noExit, result.code)
	assert.Contains(t, result.stdout, "Certonid is a Serverless SSH Certificate Authority")
	for _, command := range []string{"gencert", "encrstr", "decrstr", "encrfile", "decrfile", "randstr", "completion"} {
		assert.Contains(t, result.stdout, command)
	}
}

func TestRootVersion(t *testing.T) {
	cli := newCLI(t)
	result := cli.run("--version")
	assert.Equal(t, noExit, result.code)
	assert.Contains(t, result.stdout, "Certonid version unknown-version")
}

func TestRootUnknownCommand(t *testing.T) {
	cli := newCLI(t)
	result := cli.run("gencrt")
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "unknown command")
	assert.Contains(t, result.errors(), "gencert")
}

func TestRandstr(t *testing.T) {
	cli := newCLI(t)
	result := cli.run("randstr")
	assert.Equal(t, noExit, result.code)
	entry := result.log("Successfully generated random string")
	require.NotNil(t, entry)
	key, _ := entry["CERTONID_SYMMETRIC_KEY"].(string)
	assert.Len(t, key, 32)

	// The generated value works as a symmetric key.
	t.Setenv("CERTONID_SYMMETRIC_KEY", key)
	assert.Equal(t, noExit, cli.run("encrstr", "secret").code)

	other := cli.run("randstr").log("Successfully generated random string")
	require.NotNil(t, other)
	assert.NotEqual(t, key, other["CERTONID_SYMMETRIC_KEY"])
}

func TestRandstrRejectsArguments(t *testing.T) {
	cli := newCLI(t)
	result := cli.run("randstr", "extra")
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "unknown command")
}

func TestCompletion(t *testing.T) {
	cli := newCLI(t)
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		result := cli.run("completion", shell)
		assert.Equal(t, noExit, result.code, shell)
		assert.Contains(t, result.stdout, "certonid", shell)
	}

	result := cli.run("completion", "tcsh")
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "invalid argument")
}

func TestLogLevel(t *testing.T) {
	tests := []struct {
		name   string
		config string
		args   []string
		want   zerolog.Level
	}{
		{name: "default", want: zerolog.InfoLevel},
		{name: "from config", config: "logger:\n  level: warn\n", want: zerolog.WarnLevel},
		{name: "invalid level in config", config: "logger:\n  level: chatty\n", want: zerolog.InfoLevel},
		{name: "debug flag wins", config: "logger:\n  level: error\n", args: []string{"--debug"}, want: zerolog.DebugLevel},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cli := newCLI(t)
			if tt.config != "" {
				cli.writeConfig(tt.config)
			}
			result := cli.run(append(tt.args, "randstr")...)
			assert.Equal(t, noExit, result.code)
			assert.Equal(t, tt.want, zerolog.GlobalLevel())
			// Info output is only hidden when the level is above info.
			assert.Equal(t, tt.want <= zerolog.InfoLevel, result.log("Successfully generated random string") != nil)
		})
	}
}

func TestConfigFileFlag(t *testing.T) {
	cli := newCLI(t)
	// The default config would log at info; the explicit one silences it.
	cli.writeConfig("logger:\n  level: info\n")
	custom := cli.writeFile("~/custom/certonid.yml", "logger:\n  level: error\n")

	result := cli.run("--config", custom, "randstr")
	assert.Equal(t, noExit, result.code)
	assert.Equal(t, zerolog.ErrorLevel, zerolog.GlobalLevel())
	assert.Empty(t, result.logs)
}

func TestConfigFileErrors(t *testing.T) {
	cli := newCLI(t)
	broken := cli.writeFile("~/broken.yml", "certificates: [unclosed\n")

	result := cli.run("--config", broken, "randstr")
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "Fatal error in config file")

	result = cli.run("--config", cli.path("~/missing.yml"), "randstr")
	assert.Equal(t, 1, result.code)
	assert.Contains(t, result.errors(), "Fatal error in config file")

	// Without --config a missing ~/.certonid.yml is not an error.
	_, err := os.Stat(cli.path("~/.certonid.yml"))
	require.True(t, os.IsNotExist(err))
	assert.Equal(t, noExit, cli.run("randstr").code)
}
