package network

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestHTTPProxyRequiresDialer(t *testing.T) {
	p, err := ListenHTTPProxy(nil)
	if err == nil {
		p.Close()
		t.Fatal("a nil dialer would allow HTTP requests to bypass routing")
	}
}

func TestHTTPProxyBoundsOutboundDialAndCancelsOnClose(t *testing.T) {
	started := make(chan context.Context, 1)
	done := make(chan struct{})
	p, err := ListenHTTPProxy(func(ctx context.Context, _, _ string) (net.Conn, error) {
		started <- ctx
		select {
		case <-ctx.Done():
		case <-done:
		}
		return nil, net.ErrClosed
	})
	if err != nil {
		t.Fatal(err)
	}
	defer close(done)
	defer p.Close()
	client, err := net.DialTimeout("tcp", p.Address(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := io.WriteString(client, "GET http://internal.test/ HTTP/1.1\r\nHost: internal.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case ctx := <-started:
		if _, ok := ctx.Deadline(); !ok {
			t.Error("outbound dial has no deadline")
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("dial still running after close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dial was never called")
	}
}

func TestHTTPProxy(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "internal.test:8080" || r.Header.Get("X-Private") != "" || r.Header.Get("Proxy-Authorization") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Connection", "X-Origin-Only")
		w.Header().Set("X-Origin-Only", "off")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.Copy(w, r.Body)
	}))
	defer origin.Close()
	proxy, err := ListenHTTPProxy(func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "internal.test:8080" {
			return nil, net.InvalidAddrError(address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxy.Address()})}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	request, err := http.NewRequest(http.MethodPost, "http://internal.test:8080/action?arg=present", strings.NewReader("proxy body"))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Connection", "X-Private")
	request.Header.Set("X-Private", "off")
	request.Header.Set("Proxy-Authorization", "private")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusCreated || string(body) != "proxy body" || response.Header.Get("X-Origin-Only") != "" {
		t.Fatalf("响应未正确转发，状态 %d，正文 %q，错误 %v", response.StatusCode, body, err)
	}
}

func TestHTTPConnectBufferedDataAndClose(t *testing.T) {
	origin := startTarget(t, func(conn net.Conn) {
		defer conn.Close()
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err == nil {
			_, _ = conn.Write(b)
			_, _ = io.Copy(io.Discard, conn)
		}
	})
	proxy, err := ListenHTTPProxy(dialToTarget(origin))
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	client, err := net.DialTimeout("tcp", proxy.Address(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = io.WriteString(client, "CONNECT internal.test:443 HTTP/1.1\r\nHost: internal.test:443\r\n\r\nPING")
	if err != nil {
		t.Fatal(err)
	}
	buffer := bufio.NewReader(client)
	response, err := http.ReadResponse(buffer, &http.Request{Method: http.MethodConnect})
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("无法建立 CONNECT 隧道，响应 %v，错误 %v", response, err)
	}
	data := make([]byte, 4)
	if _, err := io.ReadFull(buffer, data); err != nil || string(data) != "PING" {
		t.Fatalf("CONNECT 未转发已缓冲的数据，读到 %q，错误 %v", data, err)
	}
	if err := proxy.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := buffer.ReadByte(); err != io.EOF {
		t.Fatalf("停止代理后隧道应关闭，读取结果 %v", err)
	}
}
