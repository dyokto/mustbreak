package main

import (
	"os"

	"github.com/kanywst/mustbreak/cmd"
)

func main() {
	os.Exit(cmd.Execute())
}
