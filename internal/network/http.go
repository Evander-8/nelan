package network

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

type HTTPProxy struct {
	listener net.Listener
	server   *http.Server
	cancel   context.CancelFunc
}

func ListenHTTPProxy(dial Dial) (*HTTPProxy, error) {
	if dial == nil {
		return nil, errors.New("HTTP proxy dialer is required")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	transport := &http.Transport{
		// Transport may outlive the request that initiated a dial. Tie the
		// dial to the proxy lifecycle as well as a bounded connect timeout.
		DialContext: func(request context.Context, network, address string) (net.Conn, error) {
			attempt, finish := context.WithTimeout(request, handshakeTimeout)
			defer finish()
			stop := context.AfterFunc(ctx, finish)
			defer stop()
			return dial(attempt, network, address)
		},
		MaxIdleConnsPerHost: -1,
		// Preserve the response encoding used by the origin server.
		DisableCompression:    true,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	server := &http.Server{
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				serveConnect(w, r, dial)
				return
			}
			forwardHTTP(w, r, transport)
		}),
	}
	go server.Serve(listener)
	return &HTTPProxy{listener: listener, server: server, cancel: cancel}, nil
}

func (p *HTTPProxy) Address() string { return p.listener.Addr().String() }

func (p *HTTPProxy) Close() error {
	p.cancel()
	// Serve may not have registered the listener when Close is called.
	listenerErr := p.listener.Close()
	serverErr := p.server.Close()
	if errors.Is(listenerErr, net.ErrClosed) {
		listenerErr = nil
	}
	if errors.Is(serverErr, net.ErrClosed) {
		serverErr = nil
	}
	return errors.Join(listenerErr, serverErr)
}

func forwardHTTP(w http.ResponseWriter, r *http.Request, transport *http.Transport) {
	if r.URL.Scheme != "http" || r.URL.Hostname() == "" || r.URL.User != nil {
		http.Error(w, "HTTP 代理需要绝对目标地址", http.StatusBadRequest)
		return
	}
	if r.Header.Get("Upgrade") != "" {
		http.Error(w, "请通过 CONNECT 建立隧道", http.StatusNotImplemented)
		return
	}
	outbound := r.Clone(r.Context())
	outbound.RequestURI = ""
	outbound.Host = outbound.URL.Host
	removeHopHeaders(outbound.Header)
	outbound.Header.Del("Forwarded")
	outbound.Header.Del("X-Forwarded-For")
	outbound.Header.Del("X-Forwarded-Host")
	outbound.Header.Del("X-Forwarded-Proto")
	response, err := transport.RoundTrip(outbound)
	if err != nil {
		http.Error(w, "无法连接目标", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	removeHopHeaders(response.Header)
	for key, values := range response.Header {
		w.Header()[key] = values
	}
	w.WriteHeader(response.StatusCode)
	bufp := relayBufPool.Get().(*[]byte)
	_, _ = io.CopyBuffer(w, response.Body, *bufp)
	relayBufPool.Put(bufp)
}

func removeHopHeaders(headers http.Header) {
	for _, line := range headers.Values("Connection") {
		for _, name := range strings.Split(line, ",") {
			headers.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		headers.Del(name)
	}
}

func serveConnect(w http.ResponseWriter, r *http.Request, dial Dial) {
	if _, _, err := net.SplitHostPort(r.Host); err != nil || r.URL.Host != r.Host || r.URL.User != nil {
		http.Error(w, "CONNECT 目标地址无效", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), handshakeTimeout)
	target, err := dial(ctx, "tcp", r.Host)
	cancel()
	if err != nil {
		http.Error(w, "无法连接目标", http.StatusBadGateway)
		return
	}
	defer target.Close()
	client, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		if errors.Is(err, http.ErrNotSupported) {
			http.Error(w, "无法建立 CONNECT 隧道", http.StatusInternalServerError)
		}
		return
	}
	defer client.Close()
	stop := context.AfterFunc(r.Context(), func() {
		_ = client.Close()
		_ = target.Close()
	})
	defer stop()
	if err := client.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return
	}
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || buffered.Flush() != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	Relay(&bufferedConn{Conn: client, reader: buffered.Reader}, target)
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(data []byte) (int, error) { return c.reader.Read(data) }

func (c *bufferedConn) CloseWrite() error {
	if writer, ok := c.Conn.(writeCloser); ok {
		return writer.CloseWrite()
	}
	return c.Conn.Close()
}
