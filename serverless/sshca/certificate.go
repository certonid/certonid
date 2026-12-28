package sshca

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/certonid/certonid/adapters/awscloud"
	"github.com/certonid/certonid/kmsauth"
	"github.com/certonid/certonid/serverless/signer"
	"github.com/certonid/certonid/utils"
	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
)

// CertificateRequest used for function arguments
type CertificateRequest struct {
	CertType     string `json:"cert_type"`
	Key          string `json:"key"`
	Username     string `json:"username"`
	Hostnames    string `json:"hostnames"`
	ValidUntil   string `json:"valid_until"`
	KMSAuthToken string `json:"kmsauth_token"`
}

func getCAPassphrase() ([]byte, error) {
	var (
		err        error
		passphrase []byte
	)

	encryptedPassphrase := viper.GetString("ca.passphrase.content")

	log.Debug().
		Str("encryptedPassphrase", encryptedPassphrase).
		Msg("Decrypting encrypted passphrase")

	switch strings.ToLower(viper.GetString("ca.passphrase.encryption")) {
	case "aws_kms":
		var (
			profile string
			region  string
		)

		if viper.IsSet("ca.passphrase.profile") {
			profile = viper.GetString("ca.passphrase.profile")
		}
		if viper.IsSet("ca.passphrase.region") {
			region = viper.GetString("ca.passphrase.region")
		}
		awsclient, err := awscloud.New(profile)
		if err != nil {
			return []byte{}, err
		}

		kmsClient := awsclient.KmsClient(region)
		passphrase, err = kmsClient.KmsDecryptText(encryptedPassphrase)
	default: // symmetric
		passphrase, err = utils.SymmetricDecrypt(encryptedPassphrase)
	}

	log.Debug().
		Err(err).
		Str("type", viper.GetString("ca.passphrase.encryption")).
		Str("encrypted_passphrase", encryptedPassphrase).
		Msg("Decrypted encrypted passphrase")

	return passphrase, err
}

func decryptCAContent(data []byte) ([]byte, error) {
	var (
		decryptedErr     error
		decryptedContent []byte
	)

	// file is not encrypted
	if !viper.IsSet("ca.encrypted") {
		log.Debug().Msg("CA key is not encrypted")
		return data, nil
	}

	encryptedContent := string(data)

	log.Debug().
		Str("encrypted_content", encryptedContent).
		Msg("Decrypting encrypted CA key")

	switch strings.ToLower(viper.GetString("ca.encrypted.encryption")) {
	case "aws_kms":
		var (
			profile string
			region  string
		)

		if viper.IsSet("ca.encrypted.profile") {
			profile = viper.GetString("ca.encrypted.profile")
		}
		if viper.IsSet("ca.encrypted.region") {
			region = viper.GetString("ca.encrypted.region")
		}
		awsclient, err := awscloud.New(profile)
		if err != nil {
			return []byte{}, err
		}

		kmsClient := awsclient.KmsClient(region)
		decryptedContent, decryptedErr = kmsClient.KmsDecryptText(encryptedContent)
	default: // symmetric
		decryptedContent, decryptedErr = utils.SymmetricDecrypt(encryptedContent)
	}

	log.Debug().
		Err(decryptedErr).
		Str("type", viper.GetString("ca.encrypted.encryption")).
		Str("encrypted_content", encryptedContent).
		Msg("Decrypted encrypted CA key")

	return decryptedContent, decryptedErr
}

func getCAFromStorage() ([]byte, error) {
	var (
		err      error
		certData []byte
	)

	log.Debug().
		Str("type", viper.GetString("ca.storage")).
		Msg("Reading CA file content")

	switch strings.ToLower(viper.GetString("ca.storage")) {
	case "aws_s3":
		// empty
		return []byte{}, fmt.Errorf("aws_s3 storage backend is not yet implemented")
	default: // file
		certData, err = os.ReadFile(viper.GetString("ca.path"))
	}

	if err != nil {
		return []byte{}, err
	}

	return decryptCAContent(certData)
}

func validateKMSAuthToken(token, username string) error {
	var (
		region string
	)

	validUntil, err := time.ParseDuration(viper.GetString("kmsauth.max_valid_until"))
	if err != nil {
		log.Error().
			Err(err).
			Str("value", viper.GetString("kmsauth.max_valid_until")).
			Msg("Invalid KMSAuth ValidUntil value")
		return fmt.Errorf("Invalid KMSAuth ValidUntil value: %w", err)
	}

	log.Debug().
		Dur("valid_until", validUntil).
		Msg("Validate KMSAuth TTL")

	if viper.IsSet("kmsauth.region") {
		region = viper.GetString("kmsauth.region")
	}

	awsclient, err := awscloud.New("")
	if err != nil {
		return err
	}
	kmsClient := awsclient.KmsClient(region)

	kmsauthContext := &kmsauth.AuthContextV2{
		From:     username,
		To:       viper.GetString("kmsauth.service_id"),
		UserType: "user",
	}

	log.Debug().
		Str("from", username).
		Str("to", viper.GetString("kmsauth.service_id")).
		Str("user_type", "user").
		Msg("KMSAuth context")

	tv := kmsauth.NewTokenValidator(
		viper.GetString("kmsauth.key_id"),
		kmsauthContext,
		validUntil,
		kmsClient,
	)

	return tv.ValidateToken(token)
}

// GenerateCertificate main function to get user of host cert
func GenerateCertificate(req *CertificateRequest) (string, error) {
	return GenerateCertificateWithContext(context.Background(), req)
}

// GenerateCertificateWithContext is GenerateCertificate bound to the invocation context.
func GenerateCertificateWithContext(ctx context.Context, req *CertificateRequest) (string, error) {
	var (
		err        error
		validUntil time.Duration
	)

	validUntil, err = time.ParseDuration(req.ValidUntil)
	if err != nil {
		log.Error().
			Err(err).
			Str("value", req.ValidUntil).
			Msg("Invalid ValidUntil value")
		return "", fmt.Errorf("Invalid ValidUntil value: %w", err)
	}

	log.Debug().
		Dur("valid until", validUntil).
		Msg("Get TTL information for certificate")

	if err = validateCAConfig(); err != nil {
		log.Error().
			Err(err).
			Msg("Invalid CA configuration")
		return "", err
	}

	// Authenticate before the CA is loaded or contacted.
	if req.CertType != utils.HostCertType {
		if err = validateKMSAuthConfig(); err != nil {
			log.Error().
				Err(err).
				Msg("Invalid KMSAuth configuration")
			return "", err
		}

		if usesKMSAuth() {
			if len(req.KMSAuthToken) == 0 {
				return "", fmt.Errorf("Need to provide KMSAuth token to get certificate")
			}

			if err = validateKMSAuthToken(req.KMSAuthToken, req.Username); err != nil {
				return "", fmt.Errorf("Error to validate kmsauth token: %w", err)
			}
		}
	}

	certSigner, err := newCASigner(ctx)
	if err != nil {
		return "", err
	}

	cert, err := certSigner.SignKey(&signer.SignRequest{
		CertType:   req.CertType,
		Key:        req.Key,
		Username:   req.Username,
		Hostnames:  req.Hostnames,
		ValidUntil: time.Now().UTC().Add(validUntil),
	})
	if err != nil {
		log.Error().
			Err(err).
			Msg("Error to sign user key")
		return "", fmt.Errorf("Error to sign user key: %w", err)
	}

	return cert, nil
}

// usesKMSAuth reports whether user certificates require a KMSAuth token.
// kmsauth.region is optional: without it the AWS SDK default region is used.
func usesKMSAuth() bool {
	return viper.IsSet("kmsauth.key_id") || viper.IsSet("kmsauth.service_id")
}

// validateKMSAuthConfig rejects a kmsauth block that has only one of key_id and
// service_id, so an incomplete config cannot silently turn authentication off.
func validateKMSAuthConfig() error {
	if !usesKMSAuth() {
		return nil
	}
	for _, key := range []string{"kmsauth.key_id", "kmsauth.service_id"} {
		if strings.TrimSpace(viper.GetString(key)) == "" {
			return fmt.Errorf("%s is required when KMSAuth is configured", key)
		}
	}
	return nil
}

func usesKMSCA() bool {
	return strings.EqualFold(viper.GetString("ca.storage"), "aws_kms")
}

// validateCAConfig rejects configuration that mixes the KMS and file backends,
// so a typo cannot silently select the wrong CA.
func validateCAConfig() error {
	configured := viper.IsSet("ca.kms")
	// AutomaticEnv does not expose environment-only children through the parent.
	for _, key := range []string{"ca.kms.key_id", "ca.kms.region", "ca.kms.profile"} {
		configured = configured || viper.IsSet(key)
	}
	if configured && !usesKMSCA() {
		return fmt.Errorf("ca.kms requires ca.storage=aws_kms")
	}
	if usesKMSCA() && strings.TrimSpace(viper.GetString("ca.kms.key_id")) == "" {
		return fmt.Errorf("ca.kms.key_id is required")
	}
	return nil
}

// newCASigner builds the signer for the configured ca.storage backend.
func newCASigner(ctx context.Context) (*signer.KeySigner, error) {
	if usesKMSCA() {
		return newKMSCASigner(ctx)
	}
	return newFileCASigner()
}

func newFileCASigner() (*signer.KeySigner, error) {
	certData, err := getCAFromStorage()
	if err != nil {
		log.Error().
			Err(err).
			Str("filepath", viper.GetString("ca.path")).
			Msg("Error to read CA file")
		return nil, fmt.Errorf("Error to read CA file from storage: %w", err)
	}

	passphrase, err := getCAPassphrase()
	if err != nil {
		log.Error().
			Err(err).
			Str("encryption", viper.GetString("ca.passphrase.encryption")).
			Msg("Error to decrypt passphrase for CA key")

		return nil, fmt.Errorf("Error to decrypt passphrase for CA key: %w", err)
	}

	certSigner, err := signer.New(certData, passphrase)
	if err != nil {
		log.Error().
			Err(err).
			Msg("Error to parse CA key")
		return nil, fmt.Errorf("Error to parse CA key: %w", err)
	}
	return certSigner, nil
}

func newKMSCASigner(ctx context.Context) (*signer.KeySigner, error) {
	var (
		profile string
		region  string
	)

	if viper.IsSet("ca.kms.profile") {
		profile = viper.GetString("ca.kms.profile")
	}
	if viper.IsSet("ca.kms.region") {
		region = viper.GetString("ca.kms.region")
	}
	awsclient, err := awscloud.NewWithContext(ctx, profile)
	if err != nil {
		log.Error().
			Err(err).
			Msg("Error to init aws client for KMS CA")
		return nil, fmt.Errorf("Error to init aws client for KMS CA: %w", err)
	}

	certSigner, err := signer.NewKMS(ctx, awsclient.KmsClient(region).Client, viper.GetString("ca.kms.key_id"))
	if err != nil {
		log.Error().
			Err(err).
			Str("key_id", viper.GetString("ca.kms.key_id")).
			Msg("Error to initialize KMS CA")
		return nil, fmt.Errorf("Error to initialize KMS CA: %w", err)
	}
	return certSigner, nil
}
