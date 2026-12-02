package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var removeCmd = &cobra.Command{
	Use:   "remove <zone/service> <KEY>",
	Short: "Remove a secret from the vault",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		service, key := args[0], args[1]

		st, err := openStore()
		if err != nil {
			return err
		}
		found, err := st.Delete(service, key)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("key %q not found in %s", key, service)
		}
		if err := st.Close(); err != nil {
			return err
		}

		fmt.Fprintf(os.Stderr, "Removed %s/%s.\n", service, key)
		return nil
	},
}
