package launch

import (
	"fmt"
	"net/url"
	"os/exec"
	"runtime"
)

func Browser(u *url.URL) error {
	var command *exec.Cmd

	switch runtime.GOOS {
	case "windows":
		command = exec.Command("rundll32", "url.dll,FileProtocolHandler", u.String())
	case "darwin":
		command = exec.Command("open", u.String())
	case "linux":
		command = exec.Command("xdg-open", u.String())
	default:
		return fmt.Errorf("operating system %q not supported", runtime.GOOS)
	}

	return command.Start()
}
