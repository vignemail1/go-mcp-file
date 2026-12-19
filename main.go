package main

import (
 "context"
 "crypto/subtle"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "log"
 "net/http"
 "os"
 "os/signal"
 "strings"
 "syscall"
 "time"

 "github.com/modelcontextprotocol/go-sdk/mcp"
 "github.com/vignemail1/go-mcp-file/internal/audit"
 "github.com/vignemail1/go-mcp-file/internal/config"
 "github.com/vignemail1/go-mcp-file/internal/files"
 "github.com/vignemail1/go-mcp-file/internal/sandbox"
)

type PathInput struct { Path string `json:"path"` }
type ReadInput struct { Path string `json:"path"`; Encoding string `json:"encoding,omitempty"`; Offset int64 `json:"offset,omitempty"`; Length int64 `json:"length,omitempty"`; MetadataOnly bool `json:"metadata_only,omitempty"` }
type ListInput struct { Path string `json:"path,omitempty"`; Recursive bool `json:"recursive,omitempty"`; Limit int `json:"limit,omitempty"`; Cursor string `json:"cursor,omitempty"` }
type WriteInput struct { Path string `json:"path"`; Content string `json:"content"`; Encoding string `json:"encoding,omitempty"`; Overwrite bool `json:"overwrite,omitempty"`; CreateParents bool `json:"create_parents,omitempty"`; ExpectedSHA256 string `json:"expected_sha256,omitempty"` }
func main(){
 cf:=flag.String("config","config.json","configuration JSON file"); flag.Parse(); c,e:=config.Load(*cf); if e!=nil{log.Fatal(e)}
 parent,e:=sandbox.Apply(c); if e!=nil{log.Fatal(e)}; if parent{return}
 al,e:=audit.Open(c.AuditFile);if e!=nil{log.Fatal(e)};defer al.Close()
 st:=files.Store{Root:c.BaseDir,MaxBytes:c.MaxFileBytes,MaxEntries:c.MaxListEntries,MaxDepth:c.MaxListDepth,MaxWork:c.MaxListWork,MaxStoredBytes:c.MaxStoredBytes,MinFreeBytes:c.MinFreeBytes,DiskSlots:make(chan struct{},c.MaxConcurrentDiskOps)}
 s:=mcp.NewServer(&mcp.Implementation{Name:"go-mcp-file",Version:"0.1.0"},nil)
 mcp.AddTool(s,&mcp.Tool{Name:"read_file",Description:"Read a bounded range and metadata from a file; content is UTF-8 or base64"},func(ctx context.Context,_ *mcp.CallToolRequest,in ReadInput)(*mcp.CallToolResult,any,error){if !c.Permissions.Read{return nil,nil,errors.New("PERMISSION_DENIED: read")};if in.Offset==0&&in.Length==0&&!in.MetadataOnly{in.Length=st.MaxBytes};m,e:=st.ReadRangeContext(ctx,in.Path,in.Offset,in.Length,in.MetadataOnly,in.Encoding);if e!=nil{return nil,nil,e};b,e:=json.Marshal(m);if e!=nil{return nil,nil,e};return text(string(b)),nil,nil})
 mcp.AddTool(s,&mcp.Tool{Name:"list_file",Description:"List files with bounded signed-cursor pagination"},func(ctx context.Context,_ *mcp.CallToolRequest,in ListInput)(*mcp.CallToolResult,any,error){if !c.Permissions.List{return nil,nil,errors.New("PERMISSION_DENIED: list")};if in.Limit==0{in.Limit=c.MaxListEntries};p,e:=st.ListPageContext(ctx,in.Path,in.Recursive,in.Limit,in.Cursor);if e!=nil{return nil,nil,e};b,e:=json.Marshal(p);if e!=nil{return nil,nil,e};return text(string(b)),nil,nil})
 mcp.AddTool(s,&mcp.Tool{Name:"write_file",Description:"Atomically write a file without clobbering unless overwrite is enabled"},func(ctx context.Context,_ *mcp.CallToolRequest,in WriteInput)(*mcp.CallToolResult,any,error){if !c.Permissions.Write{return nil,nil,errors.New("PERMISSION_DENIED: write")};e:=st.WriteConditionalContext(ctx,in.Path,in.Content,in.Encoding,in.Overwrite,in.CreateParents,in.ExpectedSHA256);if e!=nil{return nil,nil,e};return text(fmt.Sprintf("written: %s",in.Path)),nil,nil})
 mcp.AddTool(s,&mcp.Tool{Name:"delete_file",Description:"Move a regular file to private trash and return restore ID"},func(ctx context.Context,_ *mcp.CallToolRequest,in PathInput)(*mcp.CallToolResult,any,error){if !c.Permissions.Delete{return nil,nil,errors.New("PERMISSION_DENIED: delete")};id,e:=st.TrashContext(ctx,in.Path);if e!=nil{return nil,nil,e};return text("trashed: "+in.Path+"\nrestore_id: "+id),nil,nil})
 mcp.AddTool(s,&mcp.Tool{Name:"restore_file",Description:"Restore a trashed file without overwriting"},func(ctx context.Context,_ *mcp.CallToolRequest,in struct{RestoreID string `json:"restore_id"`})(*mcp.CallToolResult,any,error){if !c.Permissions.Write{return nil,nil,errors.New("PERMISSION_DENIED: restore")};p,e:=st.RestoreContext(ctx,in.RestoreID);if e!=nil{return nil,nil,e};return text("restored: "+p),nil,nil})
 h:=mcp.NewStreamableHTTPHandler(func(*http.Request)*mcp.Server{return s},&mcp.StreamableHTTPOptions{MaxRequestBodyBytes:c.MaxRequestBodyBytes,SessionTimeout:time.Duration(c.SessionTimeoutSeconds)*time.Second,PropagateRequestCancellation:true})
 mux:=http.NewServeMux();mux.Handle("/mcp",h);mux.HandleFunc("/healthz",func(w http.ResponseWriter,r *http.Request){_,_=w.Write([]byte("ok\n"))})
 guard:=http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){if r.URL.Path=="/mcp"{if c.Token!=""&&subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")),[]byte("Bearer "+c.Token))!=1{http.Error(w,"unauthorized",http.StatusUnauthorized);return};o:=r.Header.Get("Origin");if o!=""&&!allowed(o,c.AllowedOrigins){http.Error(w,"origin denied",http.StatusForbidden);return}};mux.ServeHTTP(w,r)})
 srv:=&http.Server{Addr:c.Listen,Handler:guard,ReadTimeout:time.Duration(c.ReadTimeoutSeconds)*time.Second,ReadHeaderTimeout:time.Duration(c.ReadHeaderTimeoutSeconds)*time.Second,WriteTimeout:time.Duration(c.WriteTimeoutSeconds)*time.Second,IdleTimeout:time.Duration(c.IdleTimeoutSeconds)*time.Second,MaxHeaderBytes:1<<20}
 ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM);defer stop();go func(){<-ctx.Done();x,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel();_=srv.Shutdown(x)}()
 log.Printf("MCP Streamable HTTP on %s/mcp; root=%s",c.Listen,c.BaseDir);if e:=srv.ListenAndServe();e!=nil&&e!=http.ErrServerClosed{log.Fatal(e)}
}
func text(s string)*mcp.CallToolResult{return &mcp.CallToolResult{Content:[]mcp.Content{&mcp.TextContent{Text:s}}}}
func allowed(o string,as []string)bool{for _,a:=range as{if a=="*"||strings.EqualFold(a,o){return true}};return false}
