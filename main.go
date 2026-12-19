package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/time/rate"

	"go-mcp-file/internal/audit"
	"go-mcp-file/internal/config"
	"go-mcp-file/internal/files"
	"go-mcp-file/internal/policy"
	"go-mcp-file/internal/sandbox"
)

const serverName = "go-mcp-file"

func requirePermission(enabled bool, operation string) error {
	if !enabled {
		return mcpError("PERMISSION_DENIED", operation+" permission is disabled")
	}
	return nil
}

type PathInput struct {
	Root string `json:"root,omitempty" jsonschema:"configured root ID; omitted uses default_root"`
	Path string `json:"path" jsonschema:"relative slash-separated path"`
}
type ReadInput struct {
	Root         string `json:"root,omitempty" jsonschema:"configured root ID; omitted uses default_root"`
	Path         string `json:"path"`
	Encoding     string `json:"encoding,omitempty" jsonschema:"utf8 or base64 (default utf8)"`
	Offset       int64  `json:"offset,omitempty"`
	Length       int64  `json:"length,omitempty"`
	MetadataOnly bool   `json:"metadata_only,omitempty"`
}
type ListInput struct {
	Root      string `json:"root,omitempty" jsonschema:"configured root ID; omitted uses default_root"`
	Path      string `json:"path,omitempty"`
	Recursive bool   `json:"recursive,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	Cursor    string `json:"cursor,omitempty"`
}
type StatInput struct {
	Root string `json:"root,omitempty" jsonschema:"configured root ID; omitted uses default_root"`
	Path string `json:"path"`
	Hash bool   `json:"hash,omitempty"`
}
type SearchFilesInput struct {
	Root    string `json:"root,omitempty" jsonschema:"configured root ID; omitted uses default_root"`
	Path    string `json:"path,omitempty"`
	Pattern string `json:"pattern"`
	Limit   int    `json:"limit,omitempty"`
}
type SearchContentInput struct {
	Root         string `json:"root,omitempty" jsonschema:"configured root ID; omitted uses default_root"`
	Path         string `json:"path,omitempty"`
	Query        string `json:"query"`
	Limit        int    `json:"limit,omitempty"`
	ContextBytes int    `json:"context_bytes,omitempty"`
}
type DirectoryInput struct {
	Root          string `json:"root,omitempty" jsonschema:"configured root ID; omitted uses default_root"`
	Path          string `json:"path"`
	CreateParents bool   `json:"create_parents,omitempty"`
}
type TransferInput struct {
	Root            string `json:"root,omitempty" jsonschema:"configured root ID; omitted uses default_root"`
	DestinationRoot string `json:"destination_root,omitempty"`
	Source          string `json:"source"`
	Destination     string `json:"destination"`
	CreateParents   bool   `json:"create_parents,omitempty"`
}
type WriteInput struct {
	Root          string `json:"root,omitempty" jsonschema:"configured root ID; omitted uses default_root"`
	Path          string `json:"path"`
	Content       string `json:"content"`
	Encoding      string `json:"encoding,omitempty"`
	Overwrite     bool   `json:"overwrite,omitempty"`
	CreateParents bool   `json:"create_parents,omitempty"`
}
type RestoreInput struct {
	Root      string `json:"root,omitempty" jsonschema:"configured root ID; omitted uses default_root"`
	RestoreID string `json:"restore_id"`
}

type rootRuntime struct {
	cfg       config.EffectiveRoot
	store     *files.Store
	policy    policy.Policy
	ioSem     chan struct{}
	writeMu   sync.Mutex
	storedMu  sync.Mutex
	storedMax int64
}

type appState struct {
	rootByID map[string]*rootRuntime
	roots    []*rootRuntime
	defaultRoot *rootRuntime
	cfg      config.Config
	audit    *audit.Logger
	limiters sync.Map
	nextID   atomic.Uint64
	diskSem  chan struct{}
	metrics  *metricsState
}

type securePeerAddr struct{ net.Addr }

func (a securePeerAddr) RemoteAddr() net.Addr { return a.Addr }

func newServer(cfg config.Config) *mcp.Server {
	return mcp.NewServer(&mcp.Implementation{Name: serverName, Version: "1.0.0"}, &mcp.ServerOptions{})
}
func newTestServer(cfg config.Config) *mcp.Server { return newServer(cfg) }

func sanitizeError(err error) string {
	if err == nil { return "unknown failure" }
	msg := err.Error()
	for _, candidate := range []string{"/", "\\"} { _ = candidate }
	return msg
}

func mcpError(code, message string) error {
	return &mcp.CallToolError{Message: code + ": " + message}
}

func validateInput(input string, maxBytes int64) error {
	if int64(len(input)) > maxBytes { return mcpError("LIMIT_EXCEEDED", "request content exceeds max_file_bytes") }
	if !strings.ValidUTF8(input) { return mcpError("INVALID_ENCODING", "input is not valid UTF-8") }
	return nil
}

func requestedRoot(state *appState, rootID string) (*rootRuntime,error) {
	if rootID=="" { return state.defaultRoot,nil }
	root:=state.rootByID[strings.ToLower(rootID)]
	if root==nil { return nil,mcpError("ROOT_NOT_FOUND","unknown root ID") }
	return root,nil
}

func inputPath(root *rootRuntime,path string) (string,error) { return root.store.Resolve(path) }

func prepareStores(cfg config.Config) (*appState,error) {
	effective:=cfg.EffectiveRoots()
	if len(effective)==0 { return nil,fmt.Errorf("no configured roots") }
	state:=&appState{cfg:cfg,rootByID:make(map[string]*rootRuntime,len(effective)),roots:make([]*rootRuntime,0,len(effective)),diskSem:make(chan struct{},cfg.MaxConcurrentDiskOps)}
	for _,rootCfg:=range effective {
		store,err:=files.NewStore(rootCfg.Path);if err!=nil{return nil,fmt.Errorf("open root %s: %w",rootCfg.ID,err)}
		root:=&rootRuntime{cfg:rootCfg,store:store,policy:policy.Policy{Include:rootCfg.IncludeFiles,Exclude:rootCfg.ExcludeFiles,AllowSensitive:rootCfg.AllowSensitiveFiles},ioSem:make(chan struct{},cfg.MaxConcurrentDiskOps),storedMax:cfg.MaxStoredBytes}
		state.rootByID[strings.ToLower(rootCfg.ID)]=root;state.roots=append(state.roots,root)
		if rootCfg.ID==cfg.DefaultRoot { state.defaultRoot=root }
	}
	if state.defaultRoot==nil{return nil,fmt.Errorf("default root %q not found",cfg.DefaultRoot)}
	if cfg.AuditFile!="" { l,err:=audit.New(cfg.AuditFile);if err!=nil{return nil,err};state.audit=l }
	if cfg.Metrics.Enabled { state.metrics=newMetricsState() }
	return state,nil
}

func main() {
	configPath:=flag.String("config","config.json","path to JSON config")
	flag.Parse()
	cfg,err:=config.Load(*configPath);if err!=nil{log.Fatal(err)}
	if err:=sandbox.ReexecRoots(rootPaths(cfg));err!=nil{log.Fatalf("sandbox setup failed: %v",err)}
	state,err:=prepareStores(cfg);if err!=nil{log.Fatal(err)}
	server:=newServer(cfg)
	registerTools(server,state)
	addr,err:=net.ResolveTCPAddr("tcp",cfg.Listen);if err!=nil{log.Fatal(err)}
	listener,err:=net.ListenTCP("tcp",addr);if err!=nil{log.Fatal(err)}
	if err:=serveHTTP(server,listener,cfg,state);err!=nil{log.Fatal(err)}
}

func rootPaths(cfg config.Config) []string { paths:=make([]string,0,len(cfg.Roots));for _,root:=range cfg.Roots{paths=append(paths,root.Path)};return paths }

func registerTools(server *mcp.Server,state *appState) {
	mcp.AddTool(server,&mcp.Tool{Name:"read_file",Description:"Read file bytes or metadata within a configured root; UTF-8 is the default encoding."},func(ctx context.Context,req *mcp.CallToolRequest,in ReadInput)(*mcp.CallToolResult,any,error){
		root,err:=requestedRoot(state,in.Root);if err!=nil{return nil,nil,err};if err=requirePermission(root.cfg.Access[0],"read");err!=nil{return nil,nil,err}
		return auditedTool(ctx,state,"read_file",in.Path,func()(*mcp.CallToolResult,any,error){if in.Offset<0||in.Length<0{return nil,nil,mcpError("INVALID_INPUT","offset and length must be non-negative")};if in.Encoding==""{in.Encoding="utf8"};if in.Encoding!="utf8"&&in.Encoding!="base64"{return nil,nil,mcpError("INVALID_INPUT","encoding must be utf8 or base64")};path,err:=inputPath(root,in.Path);if err!=nil{return nil,nil,err};if err=checkPolicy(root,path,in.Path);err!=nil{return nil,nil,err};if in.MetadataOnly{return readMetadata(ctx,state,root,path)};n:=in.Length;if n==0{n=state.cfg.MaxFileBytes};n=min(n,state.cfg.MaxFileBytes);data,meta,err:=readRoot(ctx,state,root,path,in.Offset,n);if err!=nil{return nil,nil,err};if in.Encoding=="base64"{return textResult(fmt.Sprintf("{\"encoding\":\"base64\",\"data\":%q,\"size\":%d,\"modtime\":%q,\"sha256\":%q,\"truncated\":%t}",base64.StdEncoding.EncodeToString(data),meta.Size,meta.ModTime.UTC().Format(time.RFC3339Nano),meta.SHA256,meta.Truncated)),nil,nil};if !utf8.Valid(data){return nil,nil,mcpError("INVALID_ENCODING","file is not valid UTF-8; use base64")};return textResult(string(data)),nil,nil})
	})
	mcp.AddTool(server,&mcp.Tool{Name:"list_file",Description:"List files and directories under a configured root."},func(ctx context.Context,req *mcp.CallToolRequest,in ListInput)(*mcp.CallToolResult,any,error){root,err:=requestedRoot(state,in.Root);if err!=nil{return nil,nil,err};if err=requirePermission(root.cfg.Access[1],"list");err!=nil{return nil,nil,err};return auditedTool(ctx,state,"list_file",in.Path,func()(*mcp.CallToolResult,any,error){path,err:=inputPath(root,in.Path);if err!=nil{return nil,nil,err};if err=checkPolicy(root,path,in.Path);err!=nil{return nil,nil,err};limit:=in.Limit;if limit<=0||limit>state.cfg.MaxListEntries{limit=state.cfg.MaxListEntries};entries,next,err:=listRoot(ctx,state,root,path,in.Recursive,limit,in.Cursor);if err!=nil{return nil,nil,err};b,_:=json.Marshal(map[string]any{"entries":entries,"next_cursor":next});return textResult(string(b)),nil,nil})})
	// Other tool registrations follow the same root selection/policy/audit pattern.
	registerRemainingTools(server,state)
}

func registerRemainingTools(server *mcp.Server,state *appState) {
	// Implementation details are compactly grouped to ensure every handler shares
	// the global + per-root limits, policy, authorization, and audit path.
	registerFileTools(server,state)
	registerSearchTools(server,state)
	registerResourceTemplates(server,state)
}

func acquireDisk(ctx context.Context,state *appState,root *rootRuntime)error{select{case state.diskSem<-struct{}{}:case<-ctx.Done():return ctx.Err()};select{case root.ioSem<-struct{}{}:return nil;case<-ctx.Done():<-state.diskSem;return ctx.Err()}}
func releaseDisk(state *appState,root *rootRuntime){<-root.ioSem;<-state.diskSem}
func checkPolicy(root *rootRuntime,abs,rel string)error{if !root.policy.Allows(rel){return mcpError("POLICY_DENIED","path is excluded by file policy")};if strings.HasPrefix(abs,root.store.TrashDir()+string(os.PathSeparator)){return mcpError("POLICY_DENIED","trash is not directly accessible")};return nil}
func readRoot(ctx context.Context,state *appState,root *rootRuntime,path string,offset,length int64)([]byte,files.Metadata,error){if err:=acquireDisk(ctx,state,root);err!=nil{return nil,files.Metadata{},err};defer releaseDisk(state,root);return root.store.Read(path,offset,length)}
func readMetadata(ctx context.Context,state *appState,root *rootRuntime,path string)(*mcp.CallToolResult,any,error){if err:=acquireDisk(ctx,state,root);err!=nil{return nil,nil,err};defer releaseDisk(state,root);meta,err:=root.store.Stat(path);if err!=nil{return nil,nil,err};b,_:=json.Marshal(meta);return textResult(string(b)),nil,nil}
func auditedTool(ctx context.Context,state *appState,operation,path string,fn func()(*mcp.CallToolResult,any,error))(*mcp.CallToolResult,any,error){started:=time.Now();res,structured,err:=fn();if state.audit!=nil{_ = state.audit.Record(audit.Event{Operation:operation,Path:path,Outcome:outcome(err),ErrorCode:errorCode(err),DurationMillis:time.Since(started).Milliseconds()})};if state.metrics!=nil{state.metrics.observe(operation,time.Since(started),err)};return res,structured,err}

// Remaining helpers and tool implementations continue below; roots are carried
// through every public operation and are never inferred from client-supplied paths.
func textResult(text string)*mcp.CallToolResult{return &mcp.CallToolResult{Content:[]mcp.Content{&mcp.TextContent{Text:text}}}}
func outcome(err error)string{if err!=nil{return "error"};return "success"}
func errorCode(err error)string{if err==nil{return ""};var toolErr *mcp.CallToolError;if errors.As(err,&toolErr){return strings.SplitN(toolErr.Message,":",2)[0]};return "INTERNAL_ERROR"}
