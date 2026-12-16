//go:build linux

package secrethubpki

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

type httpAuthRequest struct {
	Version  int    `json:"version"`
	Mode     string `json:"mode"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func httpAuthTestDirectory(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("/tmp", "sh-http-auth-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	provider := filepath.Join(directory, "secrethub-credentials")
	if err := os.Mkdir(provider, 0o700); err != nil {
		t.Fatal(err)
	}
	return provider
}

func httpAuthTestSocket(t *testing.T, response string, keepOpen bool) (string, <-chan httpAuthRequest) {
	t.Helper()
	path := filepath.Join(httpAuthTestDirectory(t), "site.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	requests := make(chan httpAuthRequest, 1)
	done := make(chan struct{})
	t.Cleanup(func() {
		close(stop)
		_ = listener.Close()
		<-done
	})
	go func() {
		defer close(done)
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
		line, err := bufio.NewReader(io.LimitReader(connection, httpAuthFrameLimit)).ReadBytes('\n')
		var request httpAuthRequest
		if err == nil && json.Unmarshal(line, &request) == nil {
			requests <- request
		}
		_, _ = io.WriteString(connection, response)
		if keepOpen {
			<-stop
		}
	}()
	return path, requests
}

func httpAuthHeader(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

func TestHTTPAuthProtocolAndHeaders(t *testing.T) {
	for _, mode := range []string{"basic", "proxy"} {
		for _, target := range []struct{ method, url string }{{"GET", "https://example.test/private"}, {"CONNECT", "example.test:443"}, {"GET", "http://origin.test/path"}} {
			t.Run(mode+"/"+target.method+"/"+target.url, func(t *testing.T) {
				path, messages := httpAuthTestSocket(t, "allow\n", false)
				m := &SecretHubHTTPAuth{Mode: mode, Socket: path}
				request := httptest.NewRequest(target.method, target.url, nil)
				request.Header.Set("Authorization", httpAuthHeader("origin", "origin-secret"))
				request.Header.Set("Proxy-Authorization", httpAuthHeader("proxy", "proxy-secret"))
				called := false
				err := m.ServeHTTP(httptest.NewRecorder(), request, caddyhttp.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) error {
					called = true
					if r.Header.Get("Proxy-Authorization") != "" {
						t.Error("proxy credentials reached downstream")
					}
					if mode == "basic" && r.Header.Get("Authorization") != "" {
						t.Error("basic credentials reached downstream")
					}
					if mode == "proxy" && r.Header.Get("Authorization") != httpAuthHeader("origin", "origin-secret") {
						t.Error("proxy authentication changed origin credentials")
					}
					return nil
				}))
				if err != nil || !called {
					t.Fatalf("authenticated request was not forwarded, error %v", err)
				}
				message := <-messages
				want := httpAuthRequest{1, mode, "origin", "origin-secret"}
				if mode == "proxy" {
					want.Username, want.Password = "proxy", "proxy-secret"
				}
				if message != want {
					t.Error("Agent did not receive exactly the selected credential and mode")
				}
			})
		}
	}
}

func TestHTTPAuthChallengesAndUnavailable(t *testing.T) {
	for _, mode := range []string{"basic", "proxy"} {
		for _, response := range []string{"deny\n", "unavailable\n", "allow", "allow\r\n", "allow\nextra", "allow\nallow\n", "", `{"status":"ok","data":{"value":"secret"}}` + "\n"} {
			t.Run(mode+"/"+strings.TrimSpace(response), func(t *testing.T) {
				path, _ := httpAuthTestSocket(t, response, false)
				m := &SecretHubHTTPAuth{Mode: mode, Socket: path, Realm: "Private area"}
				r := httptest.NewRequest("CONNECT", "origin.test:443", nil)
				header, challenge, denied := "Authorization", "WWW-Authenticate", 401
				if mode == "proxy" {
					header, challenge, denied = "Proxy-Authorization", "Proxy-Authenticate", 407
				}
				r.Header.Set(header, httpAuthHeader("gao", "private-password"))
				w := httptest.NewRecorder()
				called := false
				_ = m.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { called = true; return nil }))
				want := 503
				if response == "deny\n" {
					want = denied
					if w.Header().Get(challenge) != `Basic realm="Private area", charset="UTF-8"` {
						t.Error("missing appropriate Basic challenge")
					}
				}
				if called || w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("forwarded %v, status %d, expected %d", called, w.Code, want)
				}
				for _, secret := range []string{"gao", "private-password", "secret"} {
					if strings.Contains(w.Body.String(), secret) {
						t.Error("response leaked credentials or Agent response")
					}
				}
			})
		}
	}
}

func TestHTTPAuthRejectsMalformedHeaders(t *testing.T) {
	valid := httpAuthHeader("gao", "password")
	cases := []http.Header{
		{}, {"Authorization": {}}, {"Authorization": {valid, valid}}, {"Authorization": {valid}, "authorization": {valid}},
		{"Authorization": {"Bearer token"}}, {"Authorization": {"Basic "}}, {"Authorization": {"Basic YTp="}},
		{"Authorization": {"Basic \t" + valid[6:]}}, {"Authorization": {"Basic " + valid[6:] + "\n"}},
		{"Authorization": {httpAuthHeader("", "password")}}, {"Authorization": {httpAuthHeader("gao", "")}},
		{"Authorization": {httpAuthHeader("ga\x00o", "password")}}, {"Authorization": {httpAuthHeader("gao", "pass\x7fword")}},
		{"Authorization": {httpAuthHeader(strings.Repeat("a", 129), "password")}}, {"Authorization": {httpAuthHeader("gao", strings.Repeat("p", 1025))}},
		{"Authorization": {httpAuthHeader("\xff", "password")}}, {"Authorization": {httpAuthHeader("gao", "\xff")}},
	}
	for i, headers := range cases {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			m := &SecretHubHTTPAuth{Mode: "basic", Socket: "/run/secrethub-credentials/missing.sock"}
			r := httptest.NewRequest("GET", "https://example.test", nil)
			r.Header = headers
			w := httptest.NewRecorder()
			called := false
			_ = m.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { called = true; return nil }))
			if called || w.Code != 401 || w.Header().Get("WWW-Authenticate") != `Basic realm="SecretHub", charset="UTF-8"` {
				t.Fatalf("malformed credentials forwarded %v or returned %d", called, w.Code)
			}
		})
	}
	for _, pair := range [][2]string{{"é", "p:a:ss"}, {strings.Repeat("u", 128), strings.Repeat("p", 1024)}} {
		u, p, ok := httpAuthCredentials(http.Header{"Authorization": {httpAuthHeader(pair[0], pair[1])}}, "Authorization")
		if !ok || u != pair[0] || p != pair[1] {
			t.Error("valid boundary or UTF-8 credentials rejected")
		}
	}
}

func TestHTTPAuthRequiresEOFAndHonorsCancellation(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(fmt.Sprint(canceled), func(t *testing.T) {
			path, _ := httpAuthTestSocket(t, "allow\n", true)
			m := &SecretHubHTTPAuth{Mode: "basic", Socket: path, Timeout: caddy.Duration(30 * time.Millisecond)}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if canceled {
				cancel()
			}
			started := time.Now()
			if result := m.authenticate(ctx, "gao", "password"); result != "unavailable\n" {
				t.Fatalf("nonterminating response allowed authentication")
			}
			if time.Since(started) > time.Second {
				t.Fatal("authentication did not honor request deadline")
			}
		})
	}
	path, messages := httpAuthTestSocket(t, "allow\n", true)
	m := &SecretHubHTTPAuth{Mode: "basic", Socket: path, Timeout: caddy.Duration(10 * time.Second)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan string, 1)
	go func() { result <- m.authenticate(ctx, "gao", "password") }()
	<-messages
	cancel()
	select {
	case got := <-result:
		if got != "unavailable\n" {
			t.Error("canceled authentication was allowed")
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight authentication did not cancel")
	}
}

func TestHTTPAuthRejectsUnsafeSocket(t *testing.T) {
	for _, unsafe := range []string{"file", "symlink", "directory-symlink", "socket-mode", "directory-mode", "ancestor-mode", "missing"} {
		t.Run(unsafe, func(t *testing.T) {
			path, messages := httpAuthTestSocket(t, "allow\n", false)
			switch unsafe {
			case "file":
				_ = os.Remove(path)
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				other := path + ".real"
				if err := os.Rename(path, other); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(other, path); err != nil {
					t.Fatal(err)
				}
			case "directory-symlink":
				directory := filepath.Dir(path)
				if err := os.Rename(directory, directory+".real"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(directory+".real", directory); err != nil {
					t.Fatal(err)
				}
			case "socket-mode":
				if err := os.Chmod(path, 0o666); err != nil {
					t.Fatal(err)
				}
			case "directory-mode":
				if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
			case "ancestor-mode":
				if err := os.Chmod(filepath.Dir(filepath.Dir(path)), 0o777); err != nil {
					t.Fatal(err)
				}
			case "missing":
				path = filepath.Join(filepath.Dir(path), "missing.sock")
			}
			m := &SecretHubHTTPAuth{Mode: "basic", Socket: path}
			if got := m.authenticate(context.Background(), "gao", "password"); got != "unavailable\n" {
				t.Error("unsafe socket accepted")
			}
			select {
			case <-messages:
				t.Error("credentials sent to unsafe socket")
			default:
			}
		})
	}
}

func TestHTTPAuthCaddyfile(t *testing.T) {
	input := `secrethub_http_auth {
 mode proxy
 socket /run/secrethub-credentials/proxy.sock
 realm "Private proxy"
 timeout 3s
}`
	m := new(SecretHubHTTPAuth)
	if err := m.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err != nil {
		t.Fatal(err)
	}
	if m.Mode != "proxy" || m.Socket != "/run/secrethub-credentials/proxy.sock" || m.Realm != "Private proxy" || time.Duration(m.Timeout) != 3*time.Second {
		t.Error("incorrect parsed authentication configuration")
	}
	for _, body := range []string{
		"mode basic", "socket /run/secrethub-credentials/a.sock", "mode token\nsocket /run/secrethub-credentials/a.sock",
		"mode basic\nsocket /run/secrethub-agent/agent.sock", "mode basic\nsocket relative.sock",
		"mode basic\nsocket /run/secrethub-credentials/../agent.sock", "mode basic\nsocket /run/secrethub-credentials/a.sock\ntimeout 0s",
		"mode basic\nsocket /run/secrethub-credentials/a.sock\ntimeout 31s", "mode basic\nsocket /run/secrethub-credentials/a.sock\nunknown foo",
		"mode basic basic\nsocket /run/secrethub-credentials/a.sock", "mode basic\nmode proxy\nsocket /run/secrethub-credentials/a.sock",
		"mode basic\nsocket /run/secrethub-credentials/a.sock\nrealm foo bar", "mode basic\nsocket /run/secrethub-credentials/a.sock\nmode {\n basic\n}",
	} {
		if err := new(SecretHubHTTPAuth).UnmarshalCaddyfile(caddyfile.NewTestDispenser("secrethub_http_auth {\n" + body + "\n}")); err == nil {
			t.Errorf("invalid authentication configuration accepted: %q", body)
		}
	}
	for _, realm := range []string{"bad\"realm", "bad\\realm", "bad\nrealm", "\xff", strings.Repeat("r", 129)} {
		m := SecretHubHTTPAuth{Mode: "basic", Socket: "/run/secrethub-credentials/site.sock", Realm: realm}
		if m.Validate() == nil {
			t.Error("unsafe realm accepted")
		}
	}
	adapter := caddyconfig.GetAdapter("caddyfile")
	data, _, err := adapter.Adapt([]byte(`:8080 {
 route {
  secrethub_http_auth {
   mode basic
   socket /run/secrethub-credentials/site.sock
  }
  respond "authenticated"
 }
}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if json.Unmarshal(data, &result) != nil || !strings.Contains(string(data), `"handler":"secrethub_http_auth"`) {
		t.Error("handler was not registered with the Caddyfile adapter")
	}
}

func TestHTTPAuthMismatchedPeer(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to change fixture ownership")
	}
	path, messages := httpAuthTestSocket(t, "allow\n", false)
	if err := os.Chown(path, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(filepath.Dir(path), 65534, 65534); err != nil {
		t.Fatal(err)
	}
	m := SecretHubHTTPAuth{Mode: "basic", Socket: path}
	if result := m.authenticate(context.Background(), "gao", "password"); result != "unavailable\n" {
		t.Error("socket owner and peer UID mismatch accepted")
	}
	select {
	case <-messages:
		t.Error("credentials sent to peer with wrong UID")
	default:
	}
}

// Run as root to exercise the DynamicUser layout used by the production Agent.
func TestHTTPAuthDynamicUserPeer(t *testing.T) {
	if os.Getenv("SECRETHUB_HTTP_AUTH_TEST_HELPER") == "1" {
		path := os.Getenv("SECRETHUB_HTTP_AUTH_TEST_SOCKET")
		listener, err := net.Listen("unix", path)
		if err != nil {
			os.Exit(2)
		}
		defer listener.Close()
		if os.Chmod(path, 0o600) != nil {
			os.Exit(3)
		}
		fmt.Println("ready")
		conn, err := listener.Accept()
		if err != nil {
			os.Exit(4)
		}
		defer conn.Close()
		_, err = bufio.NewReader(conn).ReadBytes('\n')
		if err != nil {
			os.Exit(5)
		}
		_, _ = io.WriteString(conn, "allow\n")
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root to create a distinct Agent UID")
	}
	provider := httpAuthTestDirectory(t)
	const uid = 65534
	if err := os.Chown(provider, uid, uid); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(provider), 0o711); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Go's build cache parent can be private. Copy only this test binary into
	// the controlled fixture directory so the child UID can execute it.
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	childBinary := filepath.Join(filepath.Dir(provider), "test-helper")
	if err := os.WriteFile(childBinary, data, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(provider, "dynamic.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, childBinary, "-test.run=^TestHTTPAuthDynamicUserPeer$")
	command.Env = append(os.Environ(), "SECRETHUB_HTTP_AUTH_TEST_HELPER=1", "SECRETHUB_HTTP_AUTH_TEST_SOCKET="+path)
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	})
	ready, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || ready != "ready\n" {
		t.Fatal("DynamicUser helper did not start")
	}
	m := SecretHubHTTPAuth{Mode: "basic", Socket: path}
	if result := m.authenticate(context.Background(), "gao", "password"); result != "allow\n" {
		t.Error("DynamicUser Agent peer was refused")
	}
	if err := command.Wait(); err != nil {
		t.Fatal(err)
	}
}
