package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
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
	"github.com/vignemail1/go-mcp-file/internal/config"
	"github.com/vignemail1/go-mcp-file/internal/files"
	"github.com/vignemail1/go-mcp-file/internal/sandbox"
)

type PermissionError struct{ Operation string }

func (e PermissionError) Error() string {
	return "PERMISSION_DENIED: " + e.Operation + " operation is disabled by configuration"
}

func requirePermission(enabled bool, operation string) error {
	if !enabled {
		return PermissionError{Operation: operation}
	}
	return nil
}

type PathInput struct {
	Path string `json:"path" jsonschema:"relative slash-separated path"`
}
type ReadInput struct {
	Path     string `json:"path"`
	Encoding string `json:"encoding,omitempty" jsonschema:"utf8 or base64 (default utf8)"`
}
type ListInput struct {
	Path      string `json:"path,omitempty"`
	Recursive bool   `json:"recursive,omitempty"`
}
type WriteInput struct {
	Path          string `json:"path"`
	Content       string `json:"content"`
	Encoding      string `json:"encoding,omitempty"`
	Overwrite     bool   `json:"overwrite,omitempty"`
	CreateParents bool   `json:"create_parents,omitempty"`
}
type WriteOutput struct {
	Path  string `json:"path"`
	Bytes int    `json:"bytes"`
}
type StatusOutput struct {
	Path   string `json:"path"`
	Status string `json:"status"`
}

func main() {
	name := flag.String("config", "config.json", "configuration JSON file")
	flag.Parse()
	c, err := config.Load(*name)
	if err != nil {
		log.Fatal(err)
	}
	parent, err := sandbox.Apply(c)
	if err != nil {
		log.Fatal(err)
	}
	if parent {
		return
	}
	store := files.Store{Root: c.BaseDir, MaxBytes: c.MaxFileBytes, MaxEntries: c.MaxListEntries}
	s := mcp.NewServer(&mcp.Implementation{Name: "go-mcp-file", Version: "0.1.0"}, nil)
	mcp.AddTool(s, &mcp.Tool{Name: "read_file", Description: "Read a regular file inside base_dir as UTF-8 or base64"}, func(ctx context.Context, r *mcp.CallToolRequest, in ReadInput) (*mcp.CallToolResult, any, error) {
		if err := requirePermission(c.Permissions.Read, "read"); err != nil {
			return nil, nil, err
		}
		content, err := store.Read(in.Path, in.Encoding)
		if err != nil {
			return nil, nil, err
		}
		return text(content), nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "list_file", Description: "List files and directories inside base_dir"}, func(ctx context.Context, r *mcp.CallToolRequest, in ListInput) (*mcp.CallToolResult, any, error) {
		if err := requirePermission(c.Permissions.List, "list"); err != nil {
			return nil, nil, err
		}
		entries, err := store.List(in.Path, in.Recursive)
		if err != nil {
			return nil, nil, err
		}
		data, _ := json.Marshal(entries)
		return text(string(data)), nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "write_file", Description: "Atomically write a regular file inside base_dir"}, func(ctx context.Context, r *mcp.CallToolRequest, in WriteInput) (*mcp.CallToolResult, any, error) {
		if err := requirePermission(c.Permissions.Write, "write"); err != nil {
			return nil, nil, err
		}
		if err := store.Write(in.Path, in.Content, in.Encoding, in.Overwrite, in.CreateParents); err != nil {
			return nil, nil, err
		}
		return text(fmt.Sprintf("written: %s", in.Path)), nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "delete_file", Description: "Delete a regular file inside base_dir (directories and links are refused)"}, func(ctx context.Context, r *mcp.CallToolRequest, in PathInput) (*mcp.CallToolResult, any, error) {
		if err := requirePermission(c.Permissions.Delete, "delete"); err != nil {
			return nil, nil, err
		}
		if err := store.Delete(in.Path); err != nil {
			return nil, nil, err
		}
		return text("deleted: " + in.Path), nil, nil
	})
	h := protect(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil), c)
	httpServer := &http.Server{Addr: c.Listen, Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 1 << 20}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdown)
	}()
	log.Printf("MCP Streamable HTTP on http://%s/mcp; root=%s", c.Listen, c.BaseDir)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
func text(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}
func protect(next http.Handler, c config.Config) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/mcp", next)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" {
			if c.Token != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+c.Token)) != 1 {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			origin := r.Header.Get("Origin")
			if origin != "" && !originAllowed(origin, c.AllowedOrigins) {
				http.Error(w, "origin denied", http.StatusForbidden)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}
func originAllowed(origin string, allowed []string) bool {
	for _, a := range allowed {
		if a == "*" || strings.EqualFold(a, origin) {
			return true
		}
	}
	return false
}
