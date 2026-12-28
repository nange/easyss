//go:build windows

package sysproxy

import (
	"fmt"

	"golang.org/x/sys/windows"
)

const (
	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39
)

var procInternetSetOptionW = windows.NewLazySystemDLL("wininet.dll").NewProc("InternetSetOptionW")

func notifyWinINET() error {
	for _, option := range []uintptr{internetOptionSettingsChanged, internetOptionRefresh} {
		ret, _, err := procInternetSetOptionW.Call(0, option, 0, 0)
		if ret == 0 {
			return fmt.Errorf("InternetSetOption(%d): %w", option, err)
		}
	}
	return nil
}
