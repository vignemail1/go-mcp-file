package main

import (
	"os"
	"path/filepath"
	"testing"

	"go-mcp-file/internal/config"
)

func TestPrepareStoresCreatesDistinctRoots(t *testing.T) {
	a,b:=t.TempDir(),t.TempDir()
	cfg:=config.Config{Roots:[]config.Root{{ID:"one",Path:a},{ID:"two",Path:b}},MaxConcurrentDiskOps:2}
	if err:=cfg.NormalizeAndValidate();err!=nil{t.Fatal(err)}
	state,err:=prepareStores(cfg);if err!=nil{t.Fatal(err)}
	if state.defaultRoot==nil||state.defaultRoot.cfg.ID!="one"{t.Fatalf("wrong default: %#v",state.defaultRoot)}
	for _,root:=range state.roots{if err:=os.WriteFile(filepath.Join(root.store.Root(),"marker"),[]byte(root.cfg.ID),0600);err!=nil{t.Fatal(err)}}
	if state.roots[0].store.Root()==state.roots[1].store.Root(){t.Fatal("stores unexpectedly share a root")}
}
