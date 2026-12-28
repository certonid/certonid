package cmd

import (
	"os"

	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

// exit ends the process. Tests replace it to observe exit codes.
var exit = os.Exit

// er logs a fatal error and ends the process.
func er(msg interface{}) {
	log.Error().
		Msgf("Error %+v", msg)

	exit(1)
}

func showHelp(cmd *cobra.Command, args []string) error {
	cmd.HelpFunc()(cmd, args)
	return nil
}
