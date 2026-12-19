//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func reexec(root string) error {
	if os.Getenv("MCP_FILE_SANDBOXED") == "1" { return nil }
	resolved, err := filepath.EvalSymlinks(root); if err != nil { return err }
	if info, err := os.Stat(resolved); err != nil || !info.IsDir() { return fmt.Errorf("sandbox root must be a directory") }
	exe, err := os.Executable(); if err != nil { return err }
	attr := &unix.LandlockRulesetAttr{HandledAccessFS: unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE | unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK | unix.LANDLOCK_ACCESS_FS_MAKE_SYM | unix.LANDLOCK_ACCESS_FS_REFER | unix.LANDLOCK_ACCESS_FS_TRUNCATE}
	fd, err := unix.LandlockCreateRuleset(attr, 0); if err != nil { return fmt.Errorf("Landlock unavailable: %w", err) }; defer unix.Close(fd)
	rootFD, err := unix.Open(resolved, unix.O_PATH|unix.O_CLOEXEC, 0); if err != nil { return err }; defer unix.Close(rootFD)
	rules := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE | unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK | unix.LANDLOCK_ACCESS_FS_MAKE_SYM | unix.LANDLOCK_ACCESS_FS_REFER | unix.LANDLOCK_ACCESS_FS_TRUNCATE)
	if err := unix.LandlockAddRule(fd, unix.LANDLOCK_RULE_PATH_BENEATH, &unix.LandlockPathBeneathAttr{AllowedAccess: rules, ParentFd: int32(rootFD)}); err != nil { return err }
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil { return err }
	if err := unix.LandlockRestrictSelf(fd, 0); err != nil { return err }
	return unix.Exec(exe, os.Args, os.Environ())
}

func ReexecRoots(roots []string) error {
	if os.Getenv("MCP_FILE_SANDBOXED") == "1" { return nil }
	if len(roots)==0 { return fmt.Errorf("sandbox requires at least one root") }
	resolvedRoots:=make([]string,0,len(roots))
	for _,root:=range roots { resolved,err:=filepath.EvalSymlinks(root); if err!=nil{return err}; if info,err:=os.Stat(resolved);err!=nil||!info.IsDir(){return fmt.Errorf("sandbox root must be a directory")}; resolvedRoots=append(resolvedRoots,resolved) }
	exe,err:=os.Executable();if err!=nil{return err}
	attr:=&unix.LandlockRulesetAttr{HandledAccessFS:unix.LANDLOCK_ACCESS_FS_EXECUTE|unix.LANDLOCK_ACCESS_FS_WRITE_FILE|unix.LANDLOCK_ACCESS_FS_READ_FILE|unix.LANDLOCK_ACCESS_FS_READ_DIR|unix.LANDLOCK_ACCESS_FS_REMOVE_DIR|unix.LANDLOCK_ACCESS_FS_REMOVE_FILE|unix.LANDLOCK_ACCESS_FS_MAKE_CHAR|unix.LANDLOCK_ACCESS_FS_MAKE_DIR|unix.LANDLOCK_ACCESS_FS_MAKE_REG|unix.LANDLOCK_ACCESS_FS_MAKE_SOCK|unix.LANDLOCK_ACCESS_FS_MAKE_FIFO|unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK|unix.LANDLOCK_ACCESS_FS_MAKE_SYM|unix.LANDLOCK_ACCESS_FS_REFER|unix.LANDLOCK_ACCESS_FS_TRUNCATE}
	fd,err:=unix.LandlockCreateRuleset(attr,0);if err!=nil{return fmt.Errorf("Landlock unavailable: %w",err)};defer unix.Close(fd)
	for _,root:=range resolvedRoots{rootFD,err:=unix.Open(root,unix.O_PATH|unix.O_CLOEXEC,0);if err!=nil{return err};err=unix.LandlockAddRule(fd,unix.LANDLOCK_RULE_PATH_BENEATH,&unix.LandlockPathBeneathAttr{AllowedAccess:attr.HandledAccessFS,ParentFd:int32(rootFD)});unix.Close(rootFD);if err!=nil{return err}}
	if err:=unix.Prctl(unix.PR_SET_NO_NEW_PRIVS,1,0,0,0);err!=nil{return err};if err:=unix.LandlockRestrictSelf(fd,0);err!=nil{return err}
	return unix.Exec(exe,os.Args,os.Environ())
}
