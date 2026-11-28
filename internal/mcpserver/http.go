package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	mazecrypto "github.com/HACKE-RC/maze/internal/crypto"
	"github.com/HACKE-RC/maze/internal/vault"
)

const (
	// EndpointPath is the only path the HTTP transport serves.
	EndpointPath = "/mcp"

	maxRequestBytes = 4 << 20
)

// ListenHTTP binds the HTTP transport. It accepts loopback addresses only and needs the vault's
// bearer token to exist. An empty listen uses the vault default.
func (s *Service) ListenHTTP(listen string) (net.Listener, error) {
	snap, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	if listen == "" {
		listen = snap.HTTP.DefaultListen
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, fmt.Errorf("invalid listen address %q: %w", listen, err)
	}
	if !vault.IsLoopbackHost(host) {
		return nil, fmt.Errorf("refusing to listen on %q: the HTTP transport is loopback-only (127.0.0.1, ::1, localhost)", listen)
	}
	if snap.HTTP.BearerToken == "" {
		return nil, errors.New("vault has no HTTP bearer token: issue one in maze, settings")
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", listen, err)
	}
	return ln, nil
}

// RunHTTP serves MCP over Streamable HTTP on ln, from ListenHTTP, until ctx ends. Every request
// needs the vault's bearer token.
func (s *Service) RunHTTP(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.HTTPHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			_ = srv.Close()
		}
	}()

	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		<-stopped
		return nil
	}
	return err
}

// HTTPHandler returns the authenticated MCP handler. The SDK rejects requests whose Host header
// is not a loopback name (DNS rebinding); cross-origin browser requests are rejected here.
func (s *Service) HTTPHandler() http.Handler {
	streamable := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return s.server },
		&mcp.StreamableHTTPOptions{SessionTimeout: 30 * time.Minute},
	)
	mux := http.NewServeMux()
	mux.Handle(EndpointPath, s.requireBearer(http.MaxBytesHandler(streamable, maxRequestBytes)))
	return http.NewCrossOriginProtection().Handler(mux)
}

// requireBearer checks the token against the vault on every request, so a rotation in the TUI
// locks out the old token at once.
func (s *Service) requireBearer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snap, err := s.snapshot()
		if err != nil {
			http.Error(w, "vault unavailable", http.StatusServiceUnavailable)
			return
		}
		want := snap.HTTP.BearerToken
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || want == "" || !mazecrypto.ConstantTimeEqual(got, want) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="maze"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
