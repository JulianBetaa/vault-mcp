package cmd

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/DomiIRL/vault-mcp/internal/vault"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var (
	addProperty bool
	addFile     string
	addForce    bool
)

var addCmd = &cobra.Command{
	Use:   "add [--property | --file <path>] [--force] <zone/service> <KEY>",
	Short: "Add or update a secret (hidden input) or a property (visible input)",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		service, key := args[0], args[1]

		var value string
		var err error
		if addFile != "" {
			if addProperty || !strings.HasSuffix(key, vault.FileSuffix) {
				return fmt.Errorf("--file stores a secret and needs a key ending in %s, e.g. KUBECONFIG%s",
					vault.FileSuffix, vault.FileSuffix)
			}
			var data []byte
			if data, err = os.ReadFile(addFile); err != nil {
				return err
			}
			if len(data) == 0 {
				return errors.New("file is empty")
			}
			value = base64.StdEncoding.EncodeToString(data)
		} else if addProperty {
			fmt.Fprintf(os.Stderr, "Value for %s/%s (property, shown as you type): ", service, key)
			value, err = readVisible()
		} else {
			fmt.Fprintf(os.Stderr, "Value for %s/%s (input hidden): ", service, key)
			value, err = readSecret()
		}
		if err != nil {
			return err
		}

		st, err := openStore()
		if err != nil {
			return err
		}
		exists, err := st.Has(service, key)
		if err != nil {
			return err
		}

		if exists && !addForce {
			// Piped input is used up by the value, so there is nobody to ask.
			if !term.IsTerminal(int(os.Stdin.Fd())) {
				return fmt.Errorf("%s/%s already exists, pass --force to overwrite it", service, key)
			}
			fmt.Fprintf(os.Stderr, "Warning: %s/%s already exists. Overwrite? [y/N] ", service, key)
			var answer string
			fmt.Fscan(os.Stdin, &answer)
			if answer != "y" && answer != "Y" {
				fmt.Fprintln(os.Stderr, "Aborted.")
				return nil
			}
		}
		if err := st.Set(service, key, value, addProperty); err != nil {
			return err
		}
		if err := st.Close(); err != nil {
			return err
		}

		kind := "secret"
		if addProperty {
			kind = "property"
		}
		fmt.Fprintf(os.Stderr, "Saved %s/%s as %s.\n", service, key, kind)
		return nil
	},
}

func init() {
	addCmd.Flags().BoolVarP(&addProperty, "property", "p", false,
		"store as a non-secret property — value is echoed while typing and may be printed later")
	addCmd.Flags().StringVar(&addFile, "file", "",
		"store a whole file as a secret; vault-mcp exec hands the command a temp file `path` instead")
	addCmd.Flags().BoolVarP(&addForce, "force", "f", false,
		"overwrite an existing key without asking")
}

// readVisible reads one line with the terminal's normal echo on, so a property
// value can be checked before it is stored.
func readVisible() (string, error) {
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	if err != nil && line == "" {
		return "", err
	}
	if line == "" {
		return "", errors.New("value cannot be empty")
	}
	return line, nil
}

func readSecret() (string, error) {
	b, err := readSecretBytes()
	if err != nil {
		return "", err
	}
	fmt.Fprintln(os.Stderr)
	// Strip UTF-8 BOM (PowerShell adds this when piping strings to native processes)
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		b = b[3:]
	}
	if len(b) == 0 {
		return "", errors.New("value cannot be empty")
	}
	return string(b), nil
}
