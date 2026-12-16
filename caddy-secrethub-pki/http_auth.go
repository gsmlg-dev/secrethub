//go:build linux

package secrethubpki

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"golang.org/x/sys/unix"
)

const httpAuthFrameLimit = 8192

func init() {
	caddy.RegisterModule(SecretHubHTTPAuth{})
	httpcaddyfile.RegisterHandlerDirective("secrethub_http_auth", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		m := new(SecretHubHTTPAuth)
		return m, m.UnmarshalCaddyfile(h.Dispenser)
	})
}

// SecretHubHTTPAuth authenticates through a dedicated Agent credential provider.
// Each socket selects one binding and authentication mode on the Agent. Place
// this handler before the protected service in an explicitly ordered route.
// The socket carries only authentication decisions back to Caddy.
type SecretHubHTTPAuth struct {
	Mode    string         `json:"mode"`
	Socket  string         `json:"socket"`
	Realm   string         `json:"realm,omitempty"`
	Timeout caddy.Duration `json:"timeout,omitempty"`
}

func (SecretHubHTTPAuth) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.secrethub_http_auth",
		New: func() caddy.Module { return new(SecretHubHTTPAuth) },
	}
}

func (m *SecretHubHTTPAuth) Provision(_ caddy.Context) error { return m.Validate() }

func (m *SecretHubHTTPAuth) Validate() error {
	if m.Mode != "basic" && m.Mode != "proxy" {
		return errors.New("mode must be basic or proxy")
	}
	if !validHTTPAuthSocket(m.Socket) {
		return errors.New("socket must be an absolute provider path in a secrethub-credentials directory")
	}
	if !validHTTPAuthText(m.Realm, 0, 128) || strings.ContainsAny(m.Realm, "\"\\") {
		return errors.New("realm must be at most 128 UTF-8 bytes without quotes, backslashes or control characters")
	}
	if m.Timeout != 0 && (time.Duration(m.Timeout) < time.Millisecond || time.Duration(m.Timeout) > 30*time.Second) {
		return errors.New("timeout must be between 1ms and 30s")
	}
	return nil
}

func validHTTPAuthSocket(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 107 || strings.ContainsRune(path, 0) {
		return false
	}
	if filepath.Base(filepath.Dir(path)) != "secrethub-credentials" {
		return false
	}
	name := strings.TrimSuffix(filepath.Base(path), ".sock")
	if name == "" || name == "agent" || len(name) > 64 || !strings.HasSuffix(path, ".sock") {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_.-", c)) {
			return false
		}
	}
	return true
}

func (m *SecretHubHTTPAuth) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	seen := make(map[string]bool)
	for d.Next() {
		if d.NextArg() {
			return d.ArgErr()
		}
		for d.NextBlock(0) {
			key := d.Val()
			if seen[key] {
				return d.Err("duplicate authentication option")
			}
			seen[key] = true
			var value string
			if !d.AllArgs(&value) || d.NextBlock(d.Nesting()) {
				return d.ArgErr()
			}
			switch key {
			case "mode":
				m.Mode = value
			case "socket":
				m.Socket = value
			case "realm":
				m.Realm = value
			case "timeout":
				duration, err := time.ParseDuration(value)
				if err != nil || duration <= 0 {
					return d.Err("invalid authentication timeout")
				}
				m.Timeout = caddy.Duration(duration)
			default:
				return d.Err("unrecognized authentication option")
			}
		}
	}
	return m.Validate()
}

func (m *SecretHubHTTPAuth) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	header, challenge, status := "Authorization", "WWW-Authenticate", http.StatusUnauthorized
	if m.Mode == "proxy" {
		header, challenge, status = "Proxy-Authorization", "Proxy-Authenticate", http.StatusProxyAuthRequired
	}
	username, password, valid := httpAuthCredentials(r.Header, header)
	if !valid {
		m.challenge(w, challenge, status)
		return nil
	}
	decision := m.authenticate(r.Context(), username, password)
	if decision == "allow\n" {
		// A proxy request's origin Authorization belongs to the origin server.
		// Proxy credentials must never reach an origin, including in basic mode.
		deleteHTTPAuthHeader(r.Header, "Proxy-Authorization")
		if m.Mode == "basic" {
			deleteHTTPAuthHeader(r.Header, "Authorization")
		}
		return next.ServeHTTP(w, r)
	}
	if decision == "deny\n" {
		m.challenge(w, challenge, status)
		return nil
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "Authentication service unavailable", http.StatusServiceUnavailable)
	return nil
}

func (m *SecretHubHTTPAuth) challenge(w http.ResponseWriter, header string, status int) {
	realm := m.Realm
	if realm == "" {
		realm = "SecretHub"
	}
	w.Header().Set(header, `Basic realm="`+realm+`", charset="UTF-8"`)
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "Authentication required", status)
}

func deleteHTTPAuthHeader(headers http.Header, name string) {
	for key := range headers {
		if strings.EqualFold(key, name) {
			delete(headers, key)
		}
	}
}

func httpAuthCredentials(headers http.Header, name string) (string, string, bool) {
	var value string
	count := 0
	for key, values := range headers {
		if strings.EqualFold(key, name) {
			count += len(values)
			if len(values) == 1 {
				value = values[0]
			}
		}
	}
	// The longest accepted decoded value is 128 + ':' + 1024 bytes.
	if count != 1 || len(value) > 6+base64.StdEncoding.EncodedLen(1153) || len(value) < 7 || !strings.EqualFold(value[:6], "Basic ") {
		return "", "", false
	}
	encoded := value[6:]
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != encoded {
		return "", "", false
	}
	username, password, found := strings.Cut(string(decoded), ":")
	clear(decoded)
	return username, password, found && validHTTPAuthText(username, 1, 128) && validHTTPAuthText(password, 1, 1024)
}

func validHTTPAuthText(value string, minimum, maximum int) bool {
	if len(value) < minimum || len(value) > maximum || !utf8.ValidString(value) {
		return false
	}
	for _, c := range value {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func (m *SecretHubHTTPAuth) authenticate(ctx context.Context, username, password string) string {
	if m.Validate() != nil {
		return "unavailable\n"
	}
	info, err := checkedHTTPAuthSocket(m.Socket)
	if err != nil {
		return "unavailable\n"
	}
	timeout := time.Duration(m.Timeout)
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(ctx, "unix", m.Socket)
	if err != nil {
		return "unavailable\n"
	}
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if connection.SetDeadline(deadline) != nil || !trustedHTTPAuthPeer(connection, info) {
		return "unavailable\n"
	}
	current, err := os.Lstat(m.Socket)
	if err != nil || !os.SameFile(info, current) {
		return "unavailable\n"
	}
	message, err := json.Marshal(struct {
		Version  int    `json:"version"`
		Mode     string `json:"mode"`
		Username string `json:"username"`
		Password string `json:"password"`
	}{1, m.Mode, username, password})
	if err != nil || len(message)+1 > httpAuthFrameLimit {
		return "unavailable\n"
	}
	message = append(message, '\n')
	defer clear(message)
	for len(message) > 0 {
		n, err := connection.Write(message)
		if err != nil || n == 0 {
			return "unavailable\n"
		}
		message = message[n:]
	}
	response, err := io.ReadAll(io.LimitReader(connection, 14))
	if err != nil {
		return "unavailable\n"
	}
	switch string(response) {
	case "allow\n", "deny\n", "unavailable\n":
		return string(response)
	default:
		return "unavailable\n"
	}
}

// Check every path component before connecting. Root-owned sticky ancestors
// such as /tmp are safe only above the private provider directory.
func checkedHTTPAuthSocket(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		return nil, errors.New("unsafe authentication socket")
	}
	provider := filepath.Dir(path)
	providerInfo, err := os.Lstat(provider)
	socketStat, socketOK := info.Sys().(*syscall.Stat_t)
	if err != nil || !providerInfo.IsDir() || providerInfo.Mode().Perm() != 0o700 {
		return nil, errors.New("unsafe authentication provider directory")
	}
	providerStat, providerOK := providerInfo.Sys().(*syscall.Stat_t)
	if !socketOK || !providerOK || socketStat.Uid != providerStat.Uid {
		return nil, errors.New("authentication socket owner mismatch")
	}
	for directory := filepath.Dir(provider); ; directory = filepath.Dir(directory) {
		parent, err := os.Lstat(directory)
		if err != nil || !parent.IsDir() || !trustedHTTPAuthOwner(parent) {
			return nil, errors.New("unsafe authentication socket directory")
		}
		if parent.Mode().Perm()&0o022 != 0 {
			stat, ok := parent.Sys().(*syscall.Stat_t)
			if directory == filepath.Dir(provider) || parent.Mode()&os.ModeSticky == 0 || !ok || stat.Uid != 0 {
				return nil, errors.New("writable authentication socket directory")
			}
		}
		if directory == "/" {
			return info, nil
		}
	}
}

func trustedHTTPAuthOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || stat.Uid == uint32(os.Geteuid()))
}

func trustedHTTPAuthPeer(connection net.Conn, info os.FileInfo) bool {
	local, ok := connection.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := local.SyscallConn()
	if err != nil {
		return false
	}
	var credentials *unix.Ucred
	var peerErr error
	err = raw.Control(func(fd uintptr) {
		credentials, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	stat, ok := info.Sys().(*syscall.Stat_t)
	return err == nil && peerErr == nil && credentials != nil && ok && credentials.Uid == stat.Uid
}

var (
	_ caddy.Provisioner           = (*SecretHubHTTPAuth)(nil)
	_ caddy.Validator             = (*SecretHubHTTPAuth)(nil)
	_ caddyfile.Unmarshaler       = (*SecretHubHTTPAuth)(nil)
	_ caddyhttp.MiddlewareHandler = (*SecretHubHTTPAuth)(nil)
)
