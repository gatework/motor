//go:build !unix

package diagnostic

import "os/exec"

// configureProcess keeps exec's default cancellation, which kills only the
// probe itself.
func configureProcess(*exec.Cmd) {}
