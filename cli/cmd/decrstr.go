package cmd

import (
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

var (
	decrstrType          string
	decrstrAwsKmsRegion  string
	decrstrAwsKmsProfile string

	decrstrCmd = &cobra.Command{
		Use:   "decrstr [OPTIONS] TEXT",
		Short: "Decrypt text",
		Long:  `Decrypt text with symmetric or kms encryption`,
		Args:  cobra.MinimumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			text, err := decryptData(decrstrType, decrstrAwsKmsProfile, decrstrAwsKmsRegion, args[0])
			if err != nil {
				er(err)
			}

			log.Info().
				Str("text", string(text)).
				Msg("Successfully decrypted")
		},
	}
)

func init() {
	rootCmd.AddCommand(decrstrCmd)
	decrstrCmd.Flags().StringVarP(&decrstrType, "type", "t", "symmetric", "Decryption type (symmetric, aws_kms)")
	decrstrCmd.Flags().StringVar(&decrstrAwsKmsProfile, "aws-kms-profile", "", "AWS KMS Profile")
	decrstrCmd.Flags().StringVar(&decrstrAwsKmsRegion, "aws-kms-region", "", "AWS KMS Region")
}
