//go:build windows

package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	procAppContainerCreate = kernel32.NewProc("CreateAppContainerProfile")
	procAppContainerDelete = kernel32.NewProc("DeleteAppContainerProfile")
	procAppContainerSid = kernel32.NewProc("DeriveAppContainerSidFromAppContainerName")
	procConvertSIDString = kernel32.NewProc("ConvertSidToStringSidW")
	procLocalFree = kernel32.NewProc("LocalFree")
)

const fileAddFile uint32 = 0x00000002
const fileAddSubdirectory uint32 = 0x00000004
const fileTraverse uint32 = 0x00000020
const fileReadAttributes uint32 = 0x00000080
const synchronize uint32 = 0x00100000

type trustee struct { multipleTrustee uintptr; multipleTrusteeOperation uint32; trusteeForm uint32; trusteeType uint32; name uintptr }
type explicitAccess struct { permissions uint32; accessMode uint32; inheritance uint32; trustee trustee }

func reexec(root string) error { return reexecRoots([]string{root}) }

func reexecRoots(roots []string) error {
	if os.Getenv("MCP_FILE_SANDBOXED") == "1" { return nil }
	if len(roots)==0{return fmt.Errorf("sandbox requires at least one root")}
	id,err:=windows.CreateGUID();if err!=nil{return err}
	name,err:=windows.UTF16PtrFromString("go-mcp-file-"+id.String());if err!=nil{return err}
	var appSID *windows.SID;var disp uint32
	res,_,_:=procAppContainerCreate.Call(uintptr(unsafe.Pointer(name)),uintptr(unsafe.Pointer(name)),0,0,0,uintptr(unsafe.Pointer(&appSID)),uintptr(unsafe.Pointer(&disp)))
	if res!=0 { defer procAppContainerDelete.Call(uintptr(unsafe.Pointer(name))) } else { res,_,_ = procAppContainerSid.Call(uintptr(unsafe.Pointer(name)),uintptr(unsafe.Pointer(&appSID)));if res!=0{return syscall.Errno(res)};defer windows.FreeSid(appSID) }
	var sidText *uint16
	res,_,_ = procConvertSIDString.Call(uintptr(unsafe.Pointer(appSID)),uintptr(unsafe.Pointer(&sidText)));if res==0{return syscall.GetLastError()};defer procLocalFree.Call(uintptr(unsafe.Pointer(sidText)))
	sid:=windows.UTF16PtrToString(sidText)
	resolvedRoots:=make([]string,0,len(roots))
	for _,root:=range roots { resolved,err:=filepath.EvalSymlinks(root);if err!=nil{return err};if info,err:=os.Stat(resolved);err!=nil||!info.IsDir(){return fmt.Errorf("sandbox root must be a directory")};resolvedRoots=append(resolvedRoots,resolved) }
	// Grant the lowbox SID traverse-only on ancestors and full access at every root,
	// restoring original ACLs whether process creation succeeds or fails.
	original:=make(map[string][]byte)
	for _,root:=range resolvedRoots { abs,err:=filepath.Abs(root);if err!=nil{return err};parents:=[]string{};cur:=abs;for { parent:=filepath.Dir(cur);if parent==cur{break};parents=append([]string{parent},parents...);cur=parent };for _,path:=range append(parents,abs){if _,ok:=original[path];ok{continue};sd,err:=windows.GetNamedSecurityInfo(path,windows.SE_FILE_OBJECT,windows.DACL_SECURITY_INFORMATION);if err!=nil{return err};original[path]=append([]byte(nil),sd);var access uint32=windows.GENERIC_ALL;var inheritance uint32=windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE;if path!=abs {access=windows.FILE_LIST_DIRECTORY|fileTraverse|fileReadAttributes|synchronize;inheritance=0};entries:=[]explicitAccess{{permissions:access,accessMode:windows.GRANT_ACCESS,inheritance:inheritance,trustee:trustee{trusteeForm:windows.TRUSTEE_IS_SID,trusteeType:windows.TRUSTEE_IS_USER,name:uintptr(unsafe.Pointer(appSID))}}};acl,err:=windows.ACLFromEntries(entries,nil);if err!=nil{return err};if err=windows.SetNamedSecurityInfo(path,windows.SE_FILE_OBJECT,windows.DACL_SECURITY_INFORMATION,sd,acl);err!=nil{return err} } }
	restore:=func()error{var failures []string;for path,sd:=range original{if err:=windows.SetNamedSecurityInfo(path,windows.SE_FILE_OBJECT,windows.DACL_SECURITY_INFORMATION,sd,nil);err!=nil{failures=append(failures,fmt.Sprintf("restore ACL %q: %v",path,err))}};if len(failures)>0{return fmt.Errorf("%s",strings.Join(failures,"; "))};return nil};defer restore()
	self,err:=os.Executable();if err!=nil{return err};cmd:=exec.Command(self,os.Args[1:]...);cmd.Env=append(os.Environ(),"MCP_FILE_SANDBOXED=1");cmd.Stdin,cmd.Stdout,cmd.Stderr=os.Stdin,os.Stdout,os.Stderr
	if err:=cmd.Start();err!=nil{return err};waitErr:=cmd.Wait();return waitErr
}
func ReexecRoots(roots []string)error{return reexecRoots(roots)}
