package swap

import (
	"os"
	"testing"
	"time"
)

// When MOLT_SWAP_TEST_APP is set, the test binary acts as the "app" that
// molt-swap relaunches. It appends "<label> <MOLT_UPDATE_RESULT>" to the
// marker file named by its first argument, then behaves per the mode.
func TestMain(m *testing.M) {
	if mode := os.Getenv("MOLT_SWAP_TEST_APP"); mode != "" {
		os.Exit(helperApp(mode))
	}
	os.Exit(m.Run())
}

func helperApp(mode string) int {
	if len(os.Args) > 1 {
		f, err := os.OpenFile(os.Args[1], os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err == nil {
			f.WriteString(os.Getenv("MOLT_SWAP_TEST_LABEL") + " " + os.Getenv(envUpdateResult) + "\n")
			f.Close()
		}
	}
	switch mode {
	case "healthy":
		if hf := os.Getenv(envHealthFile); hf != "" {
			os.WriteFile(hf, []byte("ok"), 0o600)
		}
		time.Sleep(time.Second)
		return 0
	case "crash":
		return 3
	case "hang":
		time.Sleep(time.Minute)
		return 0
	default: // "exit"
		return 0
	}
}
