//go:build darwin

package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func reexec(root string) error {
	if os.Getenv("MCP_FILE_SANDBOXED") == "1" { return nil }
	self, err := os.Executable(); if err != nil { return err }
	resolved, err := filepath.EvalSymlinks(root); if err != nil { return err }
	if info, err := os.Stat(resolved); err != nil || !info.IsDir() { return fmt.Errorf("sandbox root must be a directory") }
	policy := `(version 1)(deny default)(allow process-exec (literal "/usr/bin/true"))(allow process-exec (literal "/usr/bin/sandbox-exec"))(allow file-read* (subpath "/System"))(allow file-read* (subpath "/usr/lib"))(allow file-read* (subpath "/usr/share/zoneinfo"))(allow file-read* (subpath "` + resolved + `"))(allow file-write* (subpath "` + resolved + `"))(allow process-fork)(allow signal (target self))`
	cmd := exec.Command("/usr/bin/sandbox-exec", "-p", policy, self, os.Args[1:]...)
	cmd.Env = append(os.Environ(), "MCP_FILE_SANDBOXED=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func ReexecRoots(roots []string) error {
	if os.Getenv("MCP_FILE_SANDBOXED") == "1" { return nil }
	if len(roots)==0 { return fmt.Errorf("sandbox requires at least one root") }
	for _, root := range roots { if strings.TrimSpace(root)=="" { return fmt.Errorf("empty sandbox root") } }
	self, err := os.Executable(); if err != nil { return err }
	parts:=[]string{`(version 1)(deny default)(allow process-exec (literal "/usr/bin/true"))(allow process-exec (literal "/usr/bin/sandbox-exec"))(allow file-read* (subpath "/System"))(allow file-read* (subpath "/usr/lib"))(allow file-read* (subpath "/usr/share/zoneinfo"))(allow process-fork)(allow signal (target self))`}
	for _,root:=range roots { resolved,err:=filepath.EvalSymlinks(root); if err!=nil{return err}; if info,err:=os.Stat(resolved);err!=nil||!info.IsDir(){return fmt.Errorf("sandbox root must be a directory")}; parts=append(parts,`(allow file-read* (subpath "`+resolved+`"))(allow file-write* (subpath "`+resolved+`"))`) }
	policy:=strings.Join(parts,"")
	cmd:=exec.Command("/usr/bin/sandbox-exec","-p",policy,self,os.Args[1:]...)
	cmd.Env=append(os.Environ(),"MCP_FILE_SANDBOXED=1");cmd.Stdin,cmd.Stdout,cmd.Stderr=os.Stdin,os.Stdout,os.Stderr
	return cmd.Run()
}
