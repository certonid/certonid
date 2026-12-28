package cmd

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/ScaleFT/sshkeys"
	homedir "github.com/mitchellh/go-homedir"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"
)

func genGetPrivateKeyPassphrase(data []byte) ([]byte, error) {
	// Attempt to parse the raw key without a passphrase
	_, err := ssh.ParseRawPrivateKey(data)

	// If the key is encrypted, ssh package will return this specific error
	var passErr *ssh.PassphraseMissingError
	if errors.As(err, &passErr) {
		fmt.Print("SSH Key Passphrase [none]: ")
		passPhrase, passPhraseErr := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Print("\n")
		if passPhraseErr != nil {
			log.Error().
				Err(passPhraseErr).
				Msg("Not provided passphrase for private key")
			return nil, passPhraseErr
		}
		return passPhrase, nil
	}

	// If there's no error (key isn't encrypted) or a different error occurs
	// (malformed key), return nil and let the downstream sshkeys parser handle it.
	return nil, nil
}

func genAddCertToAgent(cert *ssh.Certificate) error {
	var (
		privateKey    interface{}
		privateKeyErr error
	)
	expandedPrivateKey, err := homedir.Expand(genAddToSSHAgent)
	if err != nil {
		log.Error().
			Err(err).
			Str("filename", genAddToSSHAgent).
			Msg("Could not expand path")
		return fmt.Errorf("Could not expand path: %w", err)
	}

	privatKeyBytes, err := os.ReadFile(expandedPrivateKey)
	if err != nil {
		log.Error().
			Err(err).
			Str("filename", expandedPrivateKey).
			Msg("Could not read private key")
		return fmt.Errorf("Could not read private key: %w", err)
	}

	passPhrase, err := genGetPrivateKeyPassphrase(privatKeyBytes)
	if err != nil {
		log.Error().
			Err(err).
			Str("filename", expandedPrivateKey).
			Msg("Could not get passphrase for private key")
		return fmt.Errorf("Could not get passphrase for private key: %w", err)
	}

	privateKey, privateKeyErr = sshkeys.ParseEncryptedRawPrivateKey(privatKeyBytes, passPhrase)

	if privateKeyErr != nil {
		log.Error().
			Err(privateKeyErr).
			Str("filename", expandedPrivateKey).
			Msg("Could not parse private key")
		return fmt.Errorf("Could not parse private key: %w", privateKeyErr)
	}

	agentAuthSock := os.Getenv("SSH_AUTH_SOCK")
	if agentAuthSock == "" {
		log.Error().
			Err(privateKeyErr).
			Str("filename", expandedPrivateKey).
			Msg("SSH_AUTH_SOCK environment variable empty")
		return errors.New("SSH_AUTH_SOCK environment variable empty")
	}
	agentSock, err := net.Dial("unix", agentAuthSock)
	if err != nil {
		log.Error().
			Err(err).
			Str("filename", expandedPrivateKey).
			Msg("ssh-agent is not working on SSH_AUTH_SOCK socket")
		return fmt.Errorf("ssh-agent is not working on SSH_AUTH_SOCK socket: %w", err)
	}
	defer agentSock.Close()

	agentKeyring := agent.NewClient(agentSock)

	t := time.Unix(int64(cert.ValidBefore), 0)
	lifetime := t.Sub(time.Now()).Seconds()
	if lifetime <= 0 {
		log.Error().Msg("Certificate is already expired, cannot add to ssh-agent")
		return errors.New("Certificate is already expired")
	}

	if privateKey == nil {
		log.Error().
			Err(privateKeyErr).
			Str("filename", expandedPrivateKey).
			Msg("Unknown private key format")
		return errors.New("Unknown private key format")
	}

	pubcert := agent.AddedKey{
		PrivateKey:   privateKey,
		Certificate:  cert,
		Comment:      fmt.Sprintf("%s [Expires %s]", cert.KeyId, t),
		LifetimeSecs: uint32(lifetime),
	}

	err = agentKeyring.Add(pubcert)
	if err != nil {
		log.Error().
			Err(err).
			Str("filename", expandedPrivateKey).
			Msg("Unable to add cert to ssh agent")
		return fmt.Errorf("Unable to add cert to ssh agent: %w", err)
	}

	log.Info().
		Str("cert_id", cert.KeyId).
		Str("private_key", expandedPrivateKey).
		Time("valid_until", time.Unix(int64(cert.ValidBefore), 0).UTC()).
		Msg("Cetificate successfully added to ssh-agent")

	return nil
}
