package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/PeronGH/tls-gateway/internal/config"
	"github.com/PeronGH/tls-gateway/internal/proxyproto"
)

const (
	handshakeTimeout  = 10 * time.Second
	dialTimeout       = 3 * time.Second
	proxyWriteTimeout = 3 * time.Second
	idleTimeout       = 5 * time.Minute
	drainTimeout      = 30 * time.Second
	tcpKeepAlive      = 30 * time.Second
	copyBufferSize    = 32 * 1024
)

type Server struct {
	configPath string
	logger     *slog.Logger

	mu       sync.Mutex
	handles  map[string]*listenerHandle
	shutting bool
	connWG   sync.WaitGroup
	conns    sync.Map
}

type listenerHandle struct {
	logger   *slog.Logger
	listener *net.TCPListener
	state    atomic.Pointer[listenerState]
	closed   chan struct{}
}

type listenerState struct {
	name    string
	address string
	exact   map[string]*routeState
	wild    []wildcardRoute
	def     *routeState
}

type wildcardRoute struct {
	suffix string
	route  *routeState
}

type routeState struct {
	name        string
	certificate *tls.Certificate
	backends    []*net.TCPAddr
	proxy       proxyState
}

type proxyState struct {
	enabled        bool
	includeTLSTLVs bool
}

type selectedRoute struct {
	serverName string
	route      *routeState
}

type clientConn struct {
	net.Conn
	mu       sync.Mutex
	selected *selectedRoute
}

func New(configPath string, logger *slog.Logger) (*Server, error) {
	srv := &Server{
		configPath: configPath,
		logger:     logger,
		handles:    make(map[string]*listenerHandle),
	}

	if err := srv.Reload(); err != nil {
		return nil, err
	}

	return srv, nil
}

func (s *Server) Run(ctx context.Context, reloadCh <-chan os.Signal) error {
	for {
		select {
		case <-ctx.Done():
			s.logger.Info("shutdown requested")
			s.shutdown()
			return nil
		case _, ok := <-reloadCh:
			if !ok {
				reloadCh = nil
				continue
			}
			if err := s.Reload(); err != nil {
				s.logger.Error("reload failed", "error", err)
				continue
			}
			s.logger.Info("reload succeeded")
		}
	}
}

func (s *Server) Reload() error {
	snapshot, err := loadSnapshot(s.configPath)
	if err != nil {
		return err
	}
	return s.apply(snapshot)
}

func (s *Server) apply(snapshot map[string]*listenerState) error {
	newHandles := make(map[string]*listenerHandle)

	s.mu.Lock()
	if s.shutting {
		s.mu.Unlock()
		return errors.New("server is shutting down")
	}

	existing := make(map[string]*listenerHandle, len(s.handles))
	for addr, handle := range s.handles {
		existing[addr] = handle
	}
	s.mu.Unlock()

	for addr, state := range snapshot {
		if handle, ok := existing[addr]; ok {
			newHandles[addr] = handle
			continue
		}

		handle, err := s.startListener(state)
		if err != nil {
			for _, started := range newHandles {
				if _, existed := existing[started.state.Load().address]; !existed {
					started.close()
				}
			}
			return err
		}
		newHandles[addr] = handle
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shutting {
		for _, handle := range newHandles {
			if _, exists := s.handles[handle.state.Load().address]; !exists {
				handle.close()
			}
		}
		return errors.New("server is shutting down")
	}

	for addr, state := range snapshot {
		if handle, ok := s.handles[addr]; ok {
			handle.state.Store(state)
			newHandles[addr] = handle
		} else {
			newHandles[addr].state.Store(state)
		}
	}

	for addr, handle := range s.handles {
		if _, keep := snapshot[addr]; !keep {
			go handle.close()
		}
	}

	s.handles = newHandles
	s.logger.Info("config applied", "listeners", len(snapshot))
	return nil
}

func (s *Server) shutdown() {
	s.mu.Lock()
	if s.shutting {
		s.mu.Unlock()
		return
	}
	s.shutting = true
	handles := make([]*listenerHandle, 0, len(s.handles))
	for _, handle := range s.handles {
		handles = append(handles, handle)
	}
	s.mu.Unlock()

	for _, handle := range handles {
		handle.close()
	}

	done := make(chan struct{})
	go func() {
		s.connWG.Wait()
		close(done)
	}()

	timer := time.NewTimer(drainTimeout)
	defer timer.Stop()

	select {
	case <-done:
		s.logger.Info("shutdown complete")
	case <-timer.C:
		s.logger.Warn("drain timeout reached, closing active connections")
		s.conns.Range(func(key, _ any) bool {
			conn, ok := key.(net.Conn)
			if ok {
				_ = conn.Close()
			}
			return true
		})
		<-done
	}
}

func (s *Server) startListener(state *listenerState) (*listenerHandle, error) {
	addr, err := net.ResolveTCPAddr("tcp", state.address)
	if err != nil {
		return nil, err
	}

	ln, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", state.address, err)
	}

	handle := &listenerHandle{
		logger:   s.logger.With("listener", state.name, "address", state.address),
		listener: ln,
		closed:   make(chan struct{}),
	}
	handle.state.Store(state)

	go handle.serve(s)
	return handle, nil
}

func (h *listenerHandle) serve(s *Server) {
	for {
		conn, err := h.listener.AcceptTCP()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.EINVAL) {
				return
			}

			h.logger.Error("accept failed", "error", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}

		_ = conn.SetKeepAlive(true)
		_ = conn.SetKeepAlivePeriod(tcpKeepAlive)
		_ = conn.SetNoDelay(true)

		s.connWG.Add(1)
		s.conns.Store(conn, struct{}{})
		go func() {
			defer s.connWG.Done()
			defer s.conns.Delete(conn)
			h.handleConn(conn)
		}()
	}
}

func (h *listenerHandle) handleConn(raw *net.TCPConn) {
	defer raw.Close()

	wrapped := &clientConn{Conn: raw}
	tlsConn := tls.Server(wrapped, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			state := h.state.Load()
			route, serverName, err := state.matchRoute(hello.ServerName)
			if err != nil {
				return nil, err
			}
			wrapped.setSelected(route, serverName)
			return route.certificate, nil
		},
	})

	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := tlsConn.HandshakeContext(context.Background()); err != nil {
		h.logger.Warn("handshake failed", "remote", raw.RemoteAddr(), "error", err)
		return
	}
	_ = raw.SetDeadline(time.Time{})

	selected := wrapped.getSelected()
	if selected == nil {
		h.logger.Warn("handshake completed without route", "remote", raw.RemoteAddr())
		return
	}

	backend := pickBackend(raw.RemoteAddr(), selected.route.backends)
	if backend == nil {
		h.logger.Warn("no backend selected", "sni", selected.serverName)
		return
	}

	backendConn, err := net.DialTimeout("tcp", backend.String(), dialTimeout)
	if err != nil {
		h.logger.Warn("backend dial failed", "backend", backend, "sni", selected.serverName, "error", err)
		return
	}
	defer backendConn.Close()

	if tcp, ok := backendConn.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(tcpKeepAlive)
		_ = tcp.SetNoDelay(true)
	}

	state := tlsConn.ConnectionState()
	if selected.route.proxy.enabled {
		header, err := proxyproto.Build(raw.RemoteAddr(), raw.LocalAddr(), state, proxyproto.Config{
			IncludeTLSTLVs: selected.route.proxy.includeTLSTLVs,
		})
		if err != nil {
			h.logger.Warn("proxy header build failed", "backend", backend, "error", err)
			return
		}
		_ = backendConn.SetWriteDeadline(time.Now().Add(proxyWriteTimeout))
		if _, err := backendConn.Write(header); err != nil {
			h.logger.Warn("proxy header write failed", "backend", backend, "error", err)
			return
		}
		_ = backendConn.SetWriteDeadline(time.Time{})
	}

	start := time.Now()
	clientToBackend := make(chan copyResult, 1)
	backendToClient := make(chan copyResult, 1)

	go func() {
		n, err := copyWithTimeout(backendConn, tlsConn)
		if cw, ok := backendConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		clientToBackend <- copyResult{bytes: n, err: err}
	}()

	go func() {
		n, err := copyWithTimeout(tlsConn, backendConn)
		_ = tlsConn.CloseWrite()
		backendToClient <- copyResult{bytes: n, err: err}
	}()

	res1 := <-clientToBackend
	res2 := <-backendToClient

	h.logger.Info(
		"connection closed",
		"sni", selected.serverName,
		"backend", backend.String(),
		"duration", time.Since(start),
		"client_to_backend_bytes", res1.bytes,
		"backend_to_client_bytes", res2.bytes,
		"client_to_backend_error", logErr(res1.err),
		"backend_to_client_error", logErr(res2.err),
	)
}

func (h *listenerHandle) close() {
	select {
	case <-h.closed:
		return
	default:
		close(h.closed)
	}
	_ = h.listener.Close()
}

type copyResult struct {
	bytes int64
	err   error
}

func copyWithTimeout(dst net.Conn, src net.Conn) (int64, error) {
	buf := make([]byte, copyBufferSize)
	var total int64

	for {
		_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
		nr, err := src.Read(buf)
		if nr > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
			nw, writeErr := dst.Write(buf[:nr])
			total += int64(nw)
			if writeErr != nil {
				return total, writeErr
			}
			if nw != nr {
				return total, ioErrShortWrite{}
			}
		}

		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
				return total, err
			}
			if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) {
				return total, nil
			}
			if errors.Is(err, syscall.EPIPE) {
				return total, nil
			}
			return total, err
		}
	}
}

type ioErrShortWrite struct{}

func (ioErrShortWrite) Error() string { return "short write" }

func loadSnapshot(path string) (map[string]*listenerState, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}

	certs := make(map[string]*tls.Certificate)
	out := make(map[string]*listenerState, len(cfg.Listeners))
	for idx := range cfg.Listeners {
		state, err := buildListenerState(&cfg.Listeners[idx], certs)
		if err != nil {
			return nil, err
		}
		out[state.address] = state
	}

	return out, nil
}

func buildListenerState(listener *config.Listener, certs map[string]*tls.Certificate) (*listenerState, error) {
	state := &listenerState{
		name:    listener.Name,
		address: listener.Address,
		exact:   make(map[string]*routeState, len(listener.Routes)),
	}

	for idx := range listener.Routes {
		route, err := buildRouteState(listener.Name, fmt.Sprintf("route-%d", idx), &listener.Routes[idx], certs)
		if err != nil {
			return nil, err
		}

		if listener.Routes[idx].SNI != "" {
			state.exact[normalizeServerName(listener.Routes[idx].SNI)] = route
		} else {
			state.wild = append(state.wild, wildcardRoute{
				suffix: strings.TrimPrefix(normalizeServerName(listener.Routes[idx].Wildcard), "*."),
				route:  route,
			})
		}
	}

	if listener.DefaultRoute != nil {
		route, err := buildRouteState(listener.Name, "default", listener.DefaultRoute, certs)
		if err != nil {
			return nil, err
		}
		state.def = route
	}

	return state, nil
}

func buildRouteState(listenerName string, routeName string, route *config.Route, certs map[string]*tls.Certificate) (*routeState, error) {
	certKey := route.CertFile + "\x00" + route.KeyFile
	cert, ok := certs[certKey]
	if !ok {
		loaded, err := tls.LoadX509KeyPair(route.CertFile, route.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("listener %s route %s: load cert: %w", listenerName, routeName, err)
		}
		cert = &loaded
		certs[certKey] = cert
	}

	backends := make([]*net.TCPAddr, 0, len(route.Backends))
	for _, backend := range route.Backends {
		addr, err := net.ResolveTCPAddr("tcp", backend)
		if err != nil {
			return nil, err
		}
		backends = append(backends, addr)
	}

	return &routeState{
		name:        routeName,
		certificate: cert,
		backends:    backends,
		proxy: proxyState{
			enabled:        route.ProxyProtocol.Mode == "v2",
			includeTLSTLVs: route.ProxyProtocol.IncludeTLSTLVs,
		},
	}, nil
}

func (l *listenerState) matchRoute(serverName string) (*routeState, string, error) {
	serverName = normalizeServerName(serverName)

	if route, ok := l.exact[serverName]; ok {
		return route, serverName, nil
	}

	for _, wildcard := range l.wild {
		if matchesWildcard(serverName, wildcard.suffix) {
			return wildcard.route, serverName, nil
		}
	}

	if l.def != nil {
		return l.def, serverName, nil
	}

	return nil, serverName, fmt.Errorf("no route for server name %q", serverName)
}

func matchesWildcard(name, suffix string) bool {
	if name == "" || suffix == "" {
		return false
	}
	if !strings.HasSuffix(name, "."+suffix) {
		return false
	}
	left := strings.TrimSuffix(name, "."+suffix)
	return left != "" && !strings.Contains(left, ".")
}

func normalizeServerName(name string) string {
	name = strings.TrimSpace(strings.TrimSuffix(name, "."))
	return strings.ToLower(name)
}

func pickBackend(remote net.Addr, backends []*net.TCPAddr) *net.TCPAddr {
	if len(backends) == 0 {
		return nil
	}

	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		host = remote.String()
	}

	ip := net.ParseIP(host)
	if ip == nil {
		ip = []byte(host)
	}

	h := fnv.New32a()
	_, _ = h.Write(ip)
	return backends[int(h.Sum32())%len(backends)]
}

func (c *clientConn) setSelected(route *routeState, serverName string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.selected = &selectedRoute{
		serverName: serverName,
		route:      route,
	}
}

func (c *clientConn) getSelected() *selectedRoute {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.selected
}

func logErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
