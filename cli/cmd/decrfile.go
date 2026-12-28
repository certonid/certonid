package cmd

import (
	"fmt"
	"os"

	homedir "github.com/mitchellh/go-homedir"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

var (
	decrfileType          string
	decrfileAwsKmsRegion  string
	decrfileAwsKmsProfile string

	decrfileCmd = &cobra.Command{
		Use:   "decrfile [OPTIONS] FILEPATH",
		Short: "Decrypt file",
		Long:  `Decrypt file with symmetric or kms encryption`,
		Args:  cobra.MinimumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			encrFilepath, err := homedir.Expand(args[0])
			if err != nil {
				er(fmt.Errorf("Error to expand home dir: %w", err))
			}

			origFilepath := fmt.Sprintf("%s.orig", encrFilepath)

			fileBytes, err := os.ReadFile(encrFilepath)
			if err != nil {
				er(fmt.Errorf("Error to read file %s: %w", encrFilepath, err))
			}

			results, err := decryptData(decrfileType, decrfileAwsKmsProfile, decrfileAwsKmsRegion, string(fileBytes))
			if err != nil {
				er(err)
			}

			if err := writeNewFile(origFilepath, results); err != nil {
				er(err)
			}

			log.Info().
				Str("original", origFilepath).
				Str("encrypted", encrFilepath).
				Msg("Successfully decrypted file")
		},
	}
)

func init() {
	rootCmd.AddCommand(decrfileCmd)
	decrfileCmd.Flags().StringVarP(&decrfileType, "type", "t", "symmetric", "Decryption type (symmetric, aws_kms)")
	decrfileCmd.Flags().StringVar(&decrfileAwsKmsProfile, "aws-kms-profile", "", "AWS KMS Profile")
	decrfileCmd.Flags().StringVar(&decrfileAwsKmsRegion, "aws-kms-region", "", "AWS KMS Region")
}
