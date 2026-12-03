//go:build unix

package hostile

import (
	"os/exec"
	"syscall"
)

// ownGroup puts the command in its own process group and makes
// cancellation kill the whole group, so a client the shell started in the
// background does not outlive the attempt.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}
