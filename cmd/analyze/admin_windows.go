//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// adminRead lets a folder that refuses access be opened for listing with the
// backup privilege. Only --admin sets it, before any scan starts.
var adminRead bool

type adminStart int

const (
	adminRefused adminStart = iota
	adminRunHere
	adminRelaunch
)

// planAdminStart decides how --admin runs. JSON output belongs to the calling
// console, so it never opens another window. A standard account would elevate
// into a different account, whose profile would replace the user's own in the
// overview and in the protected-folder checks, so that is refused.
func planAdminStart(elevated, canElevate, asJSON bool) (adminStart, error) {
	switch {
	case elevated:
		return adminRunHere, nil
	case !canElevate:
		return adminRefused, errors.New("--admin: this account is not an administrator")
	case asJSON:
		return adminRefused, errors.New("--admin with --json needs a terminal that already runs as administrator")
	}
	return adminRelaunch, nil
}

// startAdminMode turns administrator reading on in this process, or reports
// true after starting an elevated copy in its own window.
func startAdminMode(target string, isOverview, asJSON bool) (bool, error) {
	token := windows.GetCurrentProcessToken()
	start, err := planAdminStart(token.IsElevated(), canElevateSameUser(token), asJSON)
	if err != nil {
		return false, err
	}
	if start == adminRunHere {
		adminRead = true
		return false, nil
	}

	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	args := []string{"--admin"}
	if !isOverview {
		args = append(args, target)
	}
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return false, err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return false, err
	}
	params, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	if err != nil {
		return false, err
	}
	// No timeout: the call returns once the user answers the prompt.
	err = withCOM(0, func() error {
		return windows.ShellExecute(0, verb, file, params, nil, windows.SW_SHOWNORMAL)
	})
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return false, errors.New("administrator access was declined")
	}
	if err != nil {
		return false, fmt.Errorf("cannot start as administrator: %w", err)
	}
	return true, nil
}

// canElevateSameUser reports an administrator running with the limited half of
// a split token, which UAC raises without switching accounts.
func canElevateSameUser(token windows.Token) bool {
	const tokenElevationTypeLimited = 3
	var kind, size uint32
	err := windows.GetTokenInformation(token, windows.TokenElevationType,
		(*byte)(unsafe.Pointer(&kind)), uint32(unsafe.Sizeof(kind)), &size)
	return err == nil && kind == tokenElevationTypeLimited
}

// openDirWithBackupPrivilege opens one folder for listing with SeBackupPrivilege,
// which reads past its access list without changing it. The privilege lives on
// this thread for this call only: the process token stays as it was, so nothing
// opened from Analyze inherits it and no delete runs with it.
func openDirWithBackupPrivilege(name *uint16) (handle windows.Handle, err error) {
	runtime.LockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		runtime.UnlockOSThread()
		return 0, err
	}
	defer func() {
		if revertErr := windows.RevertToSelf(); revertErr != nil {
			// Keep the goroutine on this thread, so Go ends the thread with it
			// instead of reusing one that still holds the privilege.
			if err == nil {
				_ = windows.CloseHandle(handle)
			}
			handle, err = 0, revertErr
			return
		}
		runtime.UnlockOSThread()
	}()

	var token windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, true, &token); err != nil {
		return 0, err
	}
	defer func() { _ = token.Close() }()
	privilege, err := windows.UTF16PtrFromString("SeBackupPrivilege")
	if err != nil {
		return 0, err
	}
	state := windows.Tokenprivileges{PrivilegeCount: 1}
	state.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	if err := windows.LookupPrivilegeValue(nil, privilege, &state.Privileges[0].Luid); err != nil {
		return 0, err
	}
	if err := windows.AdjustTokenPrivileges(token, false, &state, 0, nil, nil); err != nil {
		return 0, err
	}
	// A token without the privilege is not an error above; the open then fails
	// with the same access-denied result as before.
	return windows.CreateFile(name,
		windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}
