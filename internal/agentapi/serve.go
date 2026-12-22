package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/EfraHdz-git/owlid/internal/approval"
)

type owned struct {
	agent string
	at    time.Time
}

// own records which agent filed a request, so only it can poll the request;
// entries older than a grant's lifetime are dropped.
func (s *Server) own(requestID, agentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for id, o := range s.owners {
		if now.Sub(o.at) > approval.GrantTTL {
			delete(s.owners, id)
		}
	}
	s.owners[requestID] = owned{agent: agentID, at: now}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// Options configure where the API listens.
type Options struct {
	Addr     string // host:port
	CertFile string // TLS, required unless Addr is a loopback address
	KeyFile  string
}

// ErrPlaintext refuses to serve API keys over the network without TLS.
var ErrPlaintext = errors.New("agent_api: an address other than loopback needs tls_cert and tls_key " +
	"(or listen on 127.0.0.1 behind a TLS reverse proxy)")

// Loopback reports whether addr only listens on this machine.
func Loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ListenAndServe serves the API until ctx ends.
func (s *Server) ListenAndServe(ctx context.Context, o Options) error {
	tls := o.CertFile != "" || o.KeyFile != ""
	if !tls && !Loopback(o.Addr) {
		return ErrPlaintext
	}
	if tls && (o.CertFile == "" || o.KeyFile == "") {
		return errors.New("agent_api: tls_cert and tls_key go together")
	}
	l, err := net.Listen("tcp", o.Addr)
	if err != nil {
		return fmt.Errorf("agent_api: %w", err)
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		s.Close()
	}()
	if tls {
		err = srv.ServeTLS(l, o.CertFile, o.KeyFile)
	} else {
		err = srv.Serve(l)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
