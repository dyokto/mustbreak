//go:build !unix

package hostile

import "os/exec"

func ownGroup(*exec.Cmd) {}
