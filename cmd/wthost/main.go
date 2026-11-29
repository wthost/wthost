// Command wthost documents what is on a Linux host: users and sudo rights,
// SSH configuration, firewall rules, listening ports, services and more.
package main

import (
	"os"

	"github.com/wthost/wthost/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
