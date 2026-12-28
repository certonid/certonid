package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/certonid/certonid/adapters/awscloud"
	"github.com/certonid/certonid/utils"
)

// encryptData encrypts data with AWS KMS ("aws_kms") or, by default, with the
// symmetric key from CERTONID_SYMMETRIC_KEY. The result is base64 text.
func encryptData(encryption, kmsKeyID, awsProfile, awsRegion string, data []byte) (string, error) {
	switch strings.ToLower(encryption) {
	case "aws_kms":
		awsclient, err := awscloud.New(awsProfile)
		if err != nil {
			return "", err
		}
		return awsclient.KmsClient(awsRegion).KmsEncryptText(kmsKeyID, data)
	default: // symmetric
		return utils.SymmetricEncrypt(data)
	}
}

// decryptData reverses encryptData.
func decryptData(encryption, awsProfile, awsRegion, text string) ([]byte, error) {
	switch strings.ToLower(encryption) {
	case "aws_kms":
		awsclient, err := awscloud.New(awsProfile)
		if err != nil {
			return nil, err
		}
		return awsclient.KmsClient(awsRegion).KmsDecryptText(text)
	default: // symmetric
		return utils.SymmetricDecrypt(text)
	}
}

// writeNewFile creates a file that only its owner can read. It never
// overwrites an existing file.
func writeNewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("Error creating file (it may already exist): %w", err)
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("Error writing to file %s: %w", path, err)
	}
	return nil
}
