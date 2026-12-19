package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vignemail1/go-mcp-file/internal/audit"
	"github.com/vignemail1/go-mcp-file/internal/config"
	"github.com/vignemail1/go-mcp-file/internal/files"
	"github.com/vignemail1/go-mcp-file/internal/limits"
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
	Root           string `json:"root,omitempty" jsonschema:"configured root ID; omitted uses default_root"`
	Path           string `json:"path"`
	Content        string `json:"content"`
	Encoding       string `json:"encoding,omitempty"`
	Overwrite      bool   `json:"overwrite,omitempty"`
	CreateParents  bool   `json:"create_parents,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty" jsonschema:"SHA-256 of current file required for conditional overwrite"`
}
type WriteOutput struct {
	Path  string `json:"path"`
	Bytes int    `json:"bytes"`
}
type StatusOutput struct {
	Path   string `json:"path"`
	Status string `json:"status"`
}

var version = "dev"

func main() {
	name := flag.String("config", "config.json", "configuration JSON file")
	stdio := flag.Bool("stdio", false, "use MCP stdio transport instead of HTTP")
	flag.Parse()
	var c config.Config
	var err error
	if *stdio {
		c, err = config.LoadForStdio(*name)
	} else {
		c, err = config.Load(*name)
	}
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
	auditLog, err := audit.Open(c.AuditFile)
	if err != nil {
		log.Fatal(err)
	}
	defer auditLog.Close()
	stores := make(map[string]files.Store, len(c.Roots))
	rootPolicies := make(map[string]*config.Permissions, len(c.Roots))
	for _, root := range c.Roots {
		perms := *c.Permissions
		if root.Access != nil {
			perms.Read = perms.Read && root.Access.Read
			perms.List = perms.List && root.Access.List
			perms.Write = perms.Write && root.Access.Write
			perms.Delete = perms.Delete && root.Access.Delete
		}
		stores[root.ID] = files.Store{Root: root.Path, MaxBytes: c.MaxFileBytes, MaxEntries: c.MaxListEntries, MaxDepth: c.MaxListDepth, MaxWork: c.MaxListWork, MaxStoredBytes: c.MaxStoredBytes, MinFreeBytes: c.MinFreeBytes, Policy: files.Policy{Include: root.IncludeFiles, Exclude: root.ExcludeFiles, AllowSensitiveFiles: root.AllowSensitiveFiles}, DiskSlots: make(chan struct{}, c.MaxConcurrentDiskOps)}
		rootPolicies[root.ID] = &perms
	}
	storeFor := func(id string) (files.Store, *config.Permissions, string, error) {
		if id == "" {
			id = c.DefaultRoot
		}
		st, ok := stores[id]
		if !ok {
			return files.Store{}, nil, "", fmt.Errorf("unknown root %q", id)
		}
		return st, rootPolicies[id], id, nil
	}
	serverOptions := &mcp.ServerOptions{}
	if *stdio {
		serverOptions.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "go-mcp-file", Version: version}, serverOptions)
	mcp.AddTool(s, &mcp.Tool{Name: "read_file", Description: "Read a bounded range from a regular file inside base_dir with SHA-256 and metadata; binary content requires base64"}, func(ctx context.Context, r *mcp.CallToolRequest, in ReadInput) (result *mcp.CallToolResult, output any, callErr error) {
		event := auditEvent(auditLog, r, "read", in.Path)
		event.ClientAddress, _ = ctx.Value(auditAddressKey{}).(string)
		defer func() {
			event.Bytes = int64(lenResult(result))
			event.ErrorCode = errorCode(callErr)
			if callErr == nil {
				event.Outcome = "success"
			}
			auditLog.Record(event)
		}()
		rootStore, rootPerms, _, rootErr := storeFor(in.Root)
		if rootErr != nil {
			return nil, nil, rootErr
		}
		if err := requirePermission(rootPerms.Read, "read"); err != nil {
			return nil, nil, err
		}
		if in.Offset == 0 && in.Length == 0 && !in.MetadataOnly {
			in.Length = rootStore.MaxBytes
		}
		metadata, err := rootStore.ReadRangeContext(ctx, in.Path, in.Offset, in.Length, in.MetadataOnly, in.Encoding)
		if err != nil {
			return nil, nil, err
		}
		data, err := json.Marshal(metadata)
		if err != nil {
			return nil, nil, err
		}
		return text(string(data)), nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "list_file", Description: "List files and directories inside base_dir with bounded opaque-cursor pagination"}, func(ctx context.Context, r *mcp.CallToolRequest, in ListInput) (result *mcp.CallToolResult, output any, callErr error) {
		event := auditEvent(auditLog, r, "list", in.Path)
		event.ClientAddress, _ = ctx.Value(auditAddressKey{}).(string)
		defer func() {
			event.Bytes = int64(lenResult(result))
			event.ErrorCode = errorCode(callErr)
			if callErr == nil {
				event.Outcome = "success"
			}
			auditLog.Record(event)
		}()
		rootStore, rootPerms, _, rootErr := storeFor(in.Root)
		if rootErr != nil {
			return nil, nil, rootErr
		}
		if err := requirePermission(rootPerms.List, "list"); err != nil {
			return nil, nil, err
		}
		if in.Limit == 0 {
			in.Limit = c.MaxListEntries
		}
		page, err := rootStore.ListPageContext(ctx, in.Path, in.Recursive, in.Limit, in.Cursor)
		if err != nil {
			return nil, nil, err
		}
		data, _ := json.Marshal(page)
		return text(string(data)), nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "stat_file", Description: "Read regular-file metadata and optionally a bounded SHA-256"}, func(ctx context.Context, r *mcp.CallToolRequest, in StatInput) (result *mcp.CallToolResult, output any, callErr error) {
		event := auditEvent(auditLog, r, "stat", in.Path)
		event.ClientAddress, _ = ctx.Value(auditAddressKey{}).(string)
		defer func() {
			event.ErrorCode = errorCode(callErr)
			if callErr == nil {
				event.Outcome = "success"
			}
			auditLog.Record(event)
		}()
		rootStore, rootPerms, _, rootErr := storeFor(in.Root)
		if rootErr != nil {
			return nil, nil, rootErr
		}
		if err := requirePermission(rootPerms.Read, "read"); err != nil {
			return nil, nil, err
		}
		v, err := rootStore.StatContext(ctx, in.Path, in.Hash)
		if err != nil {
			return nil, nil, err
		}
		b, err := json.Marshal(v)
		if err != nil {
			return nil, nil, err
		}
		return text(string(b)), nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "search_files", Description: "Find regular files by bounded name/path glob under base_dir"}, func(ctx context.Context, r *mcp.CallToolRequest, in SearchFilesInput) (result *mcp.CallToolResult, output any, callErr error) {
		event := auditEvent(auditLog, r, "search_files", in.Path)
		event.ClientAddress, _ = ctx.Value(auditAddressKey{}).(string)
		defer func() {
			event.ErrorCode = errorCode(callErr)
			if callErr == nil {
				event.Outcome = "success"
			}
			auditLog.Record(event)
		}()
		rootStore, rootPerms, _, rootErr := storeFor(in.Root)
		if rootErr != nil {
			return nil, nil, rootErr
		}
		if err := requirePermission(rootPerms.List, "list"); err != nil {
			return nil, nil, err
		}
		if in.Limit == 0 {
			in.Limit = c.MaxListEntries
		}
		v, err := rootStore.SearchFilesContext(ctx, in.Path, in.Pattern, in.Limit)
		if err != nil {
			return nil, nil, err
		}
		b, err := json.Marshal(v)
		if err != nil {
			return nil, nil, err
		}
		return text(string(b)), nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "search_content", Description: "Search literal UTF-8 text in bounded regular files; binary files are skipped"}, func(ctx context.Context, r *mcp.CallToolRequest, in SearchContentInput) (result *mcp.CallToolResult, output any, callErr error) {
		event := auditEvent(auditLog, r, "search_content", in.Path)
		event.ClientAddress, _ = ctx.Value(auditAddressKey{}).(string)
		defer func() {
			event.ErrorCode = errorCode(callErr)
			if callErr == nil {
				event.Outcome = "success"
			}
			auditLog.Record(event)
		}()
		rootStore, rootPerms, _, rootErr := storeFor(in.Root)
		if rootErr != nil {
			return nil, nil, rootErr
		}
		if err := requirePermission(rootPerms.Read, "read"); err != nil {
			return nil, nil, err
		}
		if in.Limit == 0 {
			in.Limit = c.MaxListEntries
		}
		v, err := rootStore.SearchContentContext(ctx, in.Path, in.Query, in.Limit, in.ContextBytes)
		if err != nil {
			return nil, nil, err
		}
		b, err := json.Marshal(v)
		if err != nil {
			return nil, nil, err
		}
		return text(string(b)), nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "write_file", Description: "Atomically write a regular file inside base_dir; existing files require overwrite=true and may use expected_sha256 for compare-and-write"}, func(ctx context.Context, r *mcp.CallToolRequest, in WriteInput) (result *mcp.CallToolResult, output any, callErr error) {
		event := auditEvent(auditLog, r, "write", in.Path)
		event.ClientAddress, _ = ctx.Value(auditAddressKey{}).(string)
		defer func() {
			event.Bytes = int64(len(in.Content))
			event.ErrorCode = errorCode(callErr)
			if callErr == nil {
				event.Outcome = "success"
			}
			auditLog.Record(event)
		}()
		rootStore, rootPerms, _, rootErr := storeFor(in.Root)
		if rootErr != nil {
			return nil, nil, rootErr
		}
		if err := requirePermission(rootPerms.Write, "write"); err != nil {
			return nil, nil, err
		}
		if err := rootStore.WriteConditionalContext(ctx, in.Path, in.Content, in.Encoding, in.Overwrite, in.CreateParents, in.ExpectedSHA256); err != nil {
			return nil, nil, err
		}
		return text(fmt.Sprintf("written: %s", in.Path)), nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "delete_file", Description: "Move a regular file into confined trash; returns an opaque restore ID (directories and links are refused)"}, func(ctx context.Context, r *mcp.CallToolRequest, in PathInput) (result *mcp.CallToolResult, output any, callErr error) {
		event := auditEvent(auditLog, r, "delete", in.Path)
		event.ClientAddress, _ = ctx.Value(auditAddressKey{}).(string)
		defer func() {
			event.ErrorCode = errorCode(callErr)
			if callErr == nil {
				event.Outcome = "success"
			}
			auditLog.Record(event)
		}()
		rootStore, rootPerms, _, rootErr := storeFor(in.Root)
		if rootErr != nil {
			return nil, nil, rootErr
		}
		if err := requirePermission(rootPerms.Delete, "delete"); err != nil {
			return nil, nil, err
		}
		id, err := rootStore.TrashContext(ctx, in.Path)
		if err != nil {
			return nil, nil, err
		}
		return text("trashed: " + in.Path + "\nrestore_id: " + id), nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "restore_file", Description: "Restore a regular file from confined trash using its opaque restore_id; never overwrites"}, func(ctx context.Context, r *mcp.CallToolRequest, in struct {
		RestoreID string `json:"restore_id"`
		Root      string `json:"root,omitempty"`
	}) (result *mcp.CallToolResult, output any, callErr error) {
		event := auditEvent(auditLog, r, "restore", in.RestoreID)
		defer func() {
			event.ErrorCode = errorCode(callErr)
			if callErr == nil {
				event.Outcome = "success"
			}
			auditLog.Record(event)
		}()
		rootStore, rootPerms, _, rootErr := storeFor(in.Root)
		if rootErr != nil {
			return nil, nil, rootErr
		}
		if err := requirePermission(rootPerms.Write, "restore"); err != nil {
			return nil, nil, err
		}
		path, err := rootStore.RestoreContext(ctx, in.RestoreID)
		if err != nil {
			return nil, nil, err
		}
		return text("restored: " + path), nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "create_directory", Description: "Create a confined directory; missing parents are created only with create_parents=true"}, func(ctx context.Context, r *mcp.CallToolRequest, in DirectoryInput) (result *mcp.CallToolResult, output any, callErr error) {
		event := auditEvent(auditLog, r, "create_directory", in.Path)
		event.ClientAddress, _ = ctx.Value(auditAddressKey{}).(string)
		defer func() {
			event.ErrorCode = errorCode(callErr)
			if callErr == nil {
				event.Outcome = "success"
			}
			auditLog.Record(event)
		}()
		rootStore, rootPerms, _, rootErr := storeFor(in.Root)
		if rootErr != nil {
			return nil, nil, rootErr
		}
		if err := requirePermission(rootPerms.Write, "create_directory"); err != nil {
			return nil, nil, err
		}
		if err := rootStore.CreateDirectoryContext(ctx, in.Path, in.CreateParents); err != nil {
			return nil, nil, err
		}
		return text("created: " + in.Path), nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "move_file", Description: "Atomically move a regular file within base_dir; destination is never overwritten"}, func(ctx context.Context, r *mcp.CallToolRequest, in TransferInput) (result *mcp.CallToolResult, output any, callErr error) {
		event := auditEvent(auditLog, r, "move_file", in.Source+" -> "+in.Destination)
		event.ClientAddress, _ = ctx.Value(auditAddressKey{}).(string)
		defer func() {
			event.ErrorCode = errorCode(callErr)
			if callErr == nil {
				event.Outcome = "success"
			}
			auditLog.Record(event)
		}()
		rootStore, rootPerms, rootID, rootErr := storeFor(in.Root)
		if rootErr != nil {
			return nil, nil, rootErr
		}
		if err := validateDestinationRoot(rootID, in.DestinationRoot); err != nil {
			return nil, nil, err
		}
		if err := requirePermission(rootPerms.Write, "move"); err != nil {
			return nil, nil, err
		}
		if err := requirePermission(rootPerms.Delete, "move"); err != nil {
			return nil, nil, err
		}
		if err := rootStore.MoveContext(ctx, in.Source, in.Destination, in.CreateParents); err != nil {
			return nil, nil, err
		}
		return text("moved: " + in.Source + " -> " + in.Destination), nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "copy_file", Description: "Copy a bounded regular file within base_dir; destination is never overwritten"}, func(ctx context.Context, r *mcp.CallToolRequest, in TransferInput) (result *mcp.CallToolResult, output any, callErr error) {
		event := auditEvent(auditLog, r, "copy_file", in.Source+" -> "+in.Destination)
		event.ClientAddress, _ = ctx.Value(auditAddressKey{}).(string)
		defer func() {
			event.ErrorCode = errorCode(callErr)
			if callErr == nil {
				event.Outcome = "success"
			}
			auditLog.Record(event)
		}()
		rootStore, rootPerms, rootID, rootErr := storeFor(in.Root)
		if rootErr != nil {
			return nil, nil, rootErr
		}
		if err := validateDestinationRoot(rootID, in.DestinationRoot); err != nil {
			return nil, nil, err
		}
		if err := requirePermission(rootPerms.Write, "copy"); err != nil {
			return nil, nil, err
		}
		if err := rootStore.CopyContext(ctx, in.Source, in.Destination, in.CreateParents); err != nil {
			return nil, nil, err
		}
		return text("copied: " + in.Source + " -> " + in.Destination), nil, nil
	})
	s.AddResourceTemplate(&mcp.ResourceTemplate{Name: "file", Title: "Read-only file", Description: "Use mcp-file:///relative/path for default_root or mcp-file:///@root-id/relative/path to select a root; slash-separated relative paths.", URITemplate: "mcp-file:///{+path}"}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		u := ""
		if req != nil && req.Params != nil {
			u = req.Params.URI
		}
		event := auditEvent(auditLog, nil, "resource_read", u)
		defer func() { auditLog.Record(event) }()
		selectedURI, rootID, selectErr := selectResourceRoot(u, c.DefaultRoot, stores)
		if selectErr != nil {
			event.ErrorCode = errorCode(selectErr)
			return nil, selectErr
		}
		rootStore, rootPerms, _, rootErr := storeFor(rootID)
		if rootErr != nil {
			event.ErrorCode = errorCode(rootErr)
			return nil, rootErr
		}
		if permErr := requirePermission(rootPerms.Read, "resource read"); permErr != nil {
			event.ErrorCode = errorCode(permErr)
			return nil, permErr
		}
		data, contentType, binary, err := rootStore.ReadResourceContext(ctx, selectedURI)
		if err != nil {
			event.ErrorCode = errorCode(err)
			return nil, err
		}
		event.Outcome = "success"
		content := &mcp.ResourceContents{URI: u, MIMEType: contentType}
		if binary {
			content.Blob = data
		} else {
			content.Text = string(data)
		}
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{content}}, nil
	})
	if *stdio {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := s.Run(ctx, &mcp.StdioTransport{}); err != nil && !errors.Is(err, context.Canceled) {
			log.Fatal(err)
		}
		return
	}
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{MaxRequestBodyBytes: c.MaxRequestBodyBytes, SessionTimeout: time.Duration(c.SessionTimeoutSeconds) * time.Second, PropagateRequestCancellation: true})
	guarded := sessionLimit(mcpHandler, s, c.MaxSessions)
	h := auditRemote(auditLog, limits.New(c.RequestsPerMinute, c.RateLimitBurst, c.TrustedProxyCIDRs).Middleware(protect(guarded, c)))
	metrics := &requestMetrics{}
	h = metrics.wrap(h)
	httpServer := &http.Server{Addr: c.Listen, Handler: h, ReadTimeout: time.Duration(c.ReadTimeoutSeconds) * time.Second, ReadHeaderTimeout: time.Duration(c.ReadHeaderTimeoutSeconds) * time.Second, WriteTimeout: time.Duration(c.WriteTimeoutSeconds) * time.Second, IdleTimeout: time.Duration(c.IdleTimeoutSeconds) * time.Second, MaxHeaderBytes: 1 << 20}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if c.Metrics.Enabled {
		metricsServer := &http.Server{Addr: c.Metrics.Listen, Handler: metrics.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 4096}
		go func() {
			if e := metricsServer.ListenAndServe(); e != nil && e != http.ErrServerClosed {
				log.Printf("metrics listener: %v", e)
			}
		}()
		go func() {
			<-ctx.Done()
			shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = metricsServer.Shutdown(shutdown)
		}()
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdown)
	}()
	log.Printf("MCP Streamable HTTP on http://%s/mcp; root=%s", c.Listen, c.BaseDir)
	ln, err := net.Listen("tcp", c.Listen)
	if err != nil {
		log.Fatal(err)
	}
	ln = &limitedListener{Listener: ln, slots: make(chan struct{}, c.MaxConnections)}
	if err := httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
func selectResourceRoot(raw, defaultRoot string, stores map[string]files.Store) (string, string, error) {
	name, err := files.ParseResourceURI(raw)
	if err != nil {
		return "", "", err
	}
	parts := strings.SplitN(name, "/", 2)
	if len(parts) == 1 && strings.HasPrefix(parts[0], "@") {
		return "", "", errors.New("resource root selector requires a path")
	}
	if len(parts) == 2 && strings.HasPrefix(parts[0], "@") {
		id := strings.TrimPrefix(parts[0], "@")
		if _, ok := stores[id]; !ok || parts[1] == "" {
			return "", "", errors.New("unknown or invalid resource root")
		}
		uri, e := files.ResourceURI(parts[1])
		return uri, id, e
	}
	uri, err := files.ResourceURI(name)
	return uri, defaultRoot, err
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

type limitedListener struct {
	net.Listener
	slots chan struct{}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	l.slots <- struct{}{}
	c, e := l.Listener.Accept()
	if e != nil {
		<-l.slots
		return nil, e
	}
	return &limitedConn{Conn: c, release: func() { <-l.slots }}, nil
}

type temporaryError struct{}

func (temporaryError) Error() string   { return "connection limit reached" }
func (temporaryError) Temporary() bool { return true }

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error { e := c.Conn.Close(); c.once.Do(c.release); return e }

type sessionAdmission struct {
	mu       sync.Mutex
	starting int
}

func sessionLimit(next http.Handler, server *mcp.Server, max int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Mcp-Session-Id") != "" {
			next.ServeHTTP(w, r)
			return
		}
		admission := sessionAdmissions(server)
		admission.mu.Lock()
		n := 0
		for range server.Sessions() {
			n++
		}
		if n+admission.starting >= max {
			admission.mu.Unlock()
			http.Error(w, "session limit reached", http.StatusServiceUnavailable)
			return
		}
		admission.starting++
		admission.mu.Unlock()
		defer func() { admission.mu.Lock(); admission.starting--; admission.mu.Unlock() }()
		next.ServeHTTP(w, r)
	})
}

var admissions sync.Map

func sessionAdmissions(server *mcp.Server) *sessionAdmission {
	v, _ := admissions.LoadOrStore(server, &sessionAdmission{})
	return v.(*sessionAdmission)
}
func lenResult(r *mcp.CallToolResult) int {
	if r == nil {
		return 0
	}
	n := 0
	for _, c := range r.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			n += len(t.Text)
		}
	}
	return n
}
func errorCode(err error) string {
	if err == nil {
		return ""
	}
	if strings.Contains(err.Error(), "PERMISSION_DENIED") {
		return "permission_denied"
	}
	if errors.Is(err, os.ErrNotExist) {
		return "not_found"
	}
	if errors.Is(err, os.ErrExist) {
		return "already_exists"
	}
	if errors.Is(err, files.ErrOutside) {
		return "path_denied"
	}
	return "operation_failed"
}
func auditEvent(l *audit.Logger, r *mcp.CallToolRequest, op, path string) audit.Event {
	e := audit.Event{Operation: op, Path: path, Outcome: "denied"}
	if r != nil {
		e.RequestID = r.GetID().Raw()
		if x := r.GetExtra(); x != nil && x.Header != nil {
			e.Caller = l.Fingerprint(strings.TrimPrefix(x.Header.Get("Authorization"), "Bearer "))
		}
	}
	return e
}

type auditAddressKey struct{}

func auditRemote(l *audit.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr := audit.Address(r.RemoteAddr)
		ctx := context.WithValue(r.Context(), auditAddressKey{}, addr)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// requestMetrics uses only fixed endpoint labels; it never records paths, peers or payloads.
type requestMetrics struct {
	requests atomic.Uint64
	errors   atomic.Uint64
	nanos    atomic.Uint64
}

func (m *requestMetrics) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(rw, r)
		m.requests.Add(1)
		if rw.status >= 400 {
			m.errors.Add(1)
		}
		m.nanos.Add(uint64(time.Since(start)))
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(n int) { w.status = n; w.ResponseWriter.WriteHeader(n) }
func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}
func (m *requestMetrics) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", 405)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = fmt.Fprintf(w, "go_mcp_file_http_requests_total %d\ngo_mcp_file_http_errors_total %d\ngo_mcp_file_http_duration_seconds_sum %g\n", m.requests.Load(), m.errors.Load(), float64(m.nanos.Load())/1e9)
	})
}

func validateDestinationRoot(sourceRoot, destinationRoot string) error {
	if destinationRoot != "" && destinationRoot != sourceRoot {
		return errors.New("cross-root transfer is denied")
	}
	return nil
}
