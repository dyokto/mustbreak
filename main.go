package main

import (
	"os"

	"github.com/dyokto/mustbreak/cmd"
)

func main() {
	os.Exit(cmd.Execute())
}
