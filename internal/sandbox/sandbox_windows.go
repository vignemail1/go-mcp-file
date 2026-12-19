//go:build windows

package sandbox

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/vignemail1/go-mcp-file/internal/config"
	"golang.org/x/sys/windows"
)

const attrSecurityCapabilities = 0x00020009

var userenv = windows.NewLazySystemDLL("userenv.dll")
var createProfile = userenv.NewProc("CreateAppContainerProfile")
var deleteProfile = userenv.NewProc("DeleteAppContainerProfile")

type securityCapabilities struct {
	SID          *windows.SID
	Capabilities *windows.SIDAndAttributes
	Count        uint32
	Reserved     uint32
}

func Apply(c config.Config) (bool, error) {
	if os.Getenv(marker) == "1" {
		return false, nil
	}
	name, sid, err := makeProfile()
	if err != nil {
		return true, err
	}
	defer windows.FreeSid(sid)
	defer deleteProfile.Call(uintptr(unsafe.Pointer(mustUTF16(name))))
	var granted []string
	defer func() {
		for _, p := range granted {
			_ = setACL(sid, p, 0, windows.REVOKE_ACCESS, windows.NO_INHERITANCE)
		}
	}()
	for _, configured := range c.Roots {
		root := configured.Path
		for p := filepath.Dir(root); p != filepath.Dir(p); p = filepath.Dir(p) {
			if err := setACL(sid, p, windows.GENERIC_EXECUTE, windows.GRANT_ACCESS, windows.NO_INHERITANCE); err != nil {
				return true, fmt.Errorf("grant traversal on %s: %w", p, err)
			}
			granted = append(granted, p)
		}
		perms := *c.Permissions
		if configured.Access != nil {
			perms.Read = perms.Read && configured.Access.Read
			perms.List = perms.List && configured.Access.List
			perms.Write = perms.Write && configured.Access.Write
			perms.Delete = perms.Delete && configured.Access.Delete
		}
		var access windows.ACCESS_MASK
		if perms.Read {
			access |= windows.GENERIC_READ
		}
		if perms.List {
			access |= windows.GENERIC_EXECUTE | 0x1
		}
		if perms.Write {
			access |= windows.GENERIC_WRITE
		}
		if perms.Delete {
			access |= windows.DELETE
		}
		if access != 0 {
			if err := setACL(sid, root, access, windows.GRANT_ACCESS, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT); err != nil {
				return true, fmt.Errorf("grant root ACL %s: %w", root, err)
			}
			granted = append(granted, root)
		}
	}
	return true, launch(c, name, sid)
}

func launch(c config.Config, name string, sid *windows.SID) error {
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return err
	}
	defer attrs.Delete()
	caps := securityCapabilities{SID: sid}
	if err := attrs.Update(attrSecurityCapabilities, unsafe.Pointer(&caps), unsafe.Sizeof(caps)); err != nil {
		return err
	}
	handles := []windows.Handle{windows.Handle(os.Stdin.Fd()), windows.Handle(os.Stdout.Fd()), windows.Handle(os.Stderr.Fd())}
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0])); err != nil {
		return err
	}
	exe, _ := os.Executable()
	exe16, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	args := append([]string{exe}, os.Args[1:]...)
	command, _ := windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	env := append(os.Environ(), marker+"=1")
	block, err := windows.UTF16FromString(strings.Join(env, "\x00") + "\x00")
	if err != nil {
		return err
	}
	dir, _ := windows.UTF16PtrFromString(c.BaseDir)
	si := windows.StartupInfoEx{StartupInfo: windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfoEx{})), Flags: windows.STARTF_USESTDHANDLES, StdInput: handles[0], StdOutput: handles[1], StdErr: handles[2]}, ProcThreadAttributeList: attrs.List()}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(exe16, command, nil, nil, true, windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT, &block[0], dir, &si.StartupInfo, &pi); err != nil {
		return fmt.Errorf("AppContainer CreateProcess: %w", err)
	}
	defer windows.CloseHandle(pi.Process)
	windows.CloseHandle(pi.Thread)
	_, err = windows.WaitForSingleObject(pi.Process, windows.INFINITE)
	return err
}

func makeProfile() (string, *windows.SID, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	name := "go-mcp-file-" + hex.EncodeToString(b)
	n := mustUTF16(name)
	d := mustUTF16("Temporary MCP file sandbox")
	var sid *windows.SID
	hr, _, _ := createProfile.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(d)), 0, 0, uintptr(unsafe.Pointer(&sid)))
	if hr != 0 {
		return "", nil, fmt.Errorf("CreateAppContainerProfile HRESULT 0x%08x", uint32(hr))
	}
	return name, sid, nil
}
func mustUTF16(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
func setACL(sid *windows.SID, path string, access windows.ACCESS_MASK, mode windows.ACCESS_MODE, inheritance uint32) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	old, _, err := sd.DACL()
	if err != nil {
		return err
	}
	entry := windows.EXPLICIT_ACCESS{AccessPermissions: access, AccessMode: mode, Inheritance: inheritance, Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_GROUP, TrusteeValue: windows.TrusteeValueFromSID(sid)}}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{entry}, old)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
