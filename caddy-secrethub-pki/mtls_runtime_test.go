package secrethubpki

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

// A real Caddy connection policy must check its verifier on resumed sessions.
// Installing VerifyPeerCertificate directly on an httptest TLS server would
// miss this boundary because Go does not call it when a session is resumed.
func TestCaddyClientAuthRuntimeRevocation(t *testing.T) {
	for _, protocol := range []struct {
		name    string
		version uint16
	}{{"tls1.2", tls.VersionTLS12}, {"tls1.3", tls.VersionTLS13}} {
		t.Run(protocol.name, func(t *testing.T) {
			h := newTestHarness(t)
			h.writeBundle(t, 1, 1, nil, time.Now().Add(time.Hour))
			firstGeneration := filepath.Join(h.tmpDir, "generation-1")
			if err := os.Rename(h.currentDir, firstGeneration); err != nil {
				t.Fatal(err)
			}
			current := filepath.Join(h.tmpDir, "current")
			if err := os.Symlink(firstGeneration, current); err != nil {
				t.Fatal(err)
			}

			certificateFile, keyFile := runtimeServerCertificate(t, h)
			address, port := runtimeLoopbackAddress(t)
			input := fmt.Sprintf(`{
	admin off
	persist_config off
	auto_https off
	grace_period 1s
	storage file_system {
		root %q
	}
	servers {
		protocols h1
	}
}
https://caddy-pki.example.test:%d {
	bind 127.0.0.1
	tls %q %q {
		protocols %s %s
		client_auth {
			mode require_and_verify
			trust_pool file %q
			verifier secrethub_client_auth {
				bundle_dir %q
				watermark_file %q
				expected_ca_fingerprint %s
				poll_interval 20ms
			}
		}
	}
	respond "VERIFIED" 200
}
`, t.TempDir(), port, certificateFile, keyFile, protocol.name, protocol.name,
				filepath.Join(current, "ca.crt"), h.tmpDir, h.caddyWMFile, h.caFingerprintHex())
			adapter := caddyconfig.GetAdapter("caddyfile")
			if adapter == nil {
				t.Fatal("Caddyfile adapter is not registered")
			}
			config, _, err := adapter.Adapt([]byte(input), nil)
			if err != nil {
				t.Fatalf("trust_pool file and SecretHub TLS verifier must adapt together: %v", err)
			}
			assertRuntimeClientAuthConfig(t, config, filepath.Join(current, "ca.crt"), h)
			if err := caddy.Load(config, true); err != nil {
				t.Fatalf("start Caddy with pinned SecretHub client CA and CRL: %v", err)
			}
			t.Cleanup(func() {
				if err := caddy.Stop(); err != nil {
					t.Errorf("stop temporary Caddy: %v", err)
				}
			})

			roots := x509.NewCertPool()
			roots.AddCert(h.caCert)
			base := &tls.Config{
				RootCAs: roots, ServerName: "caddy-pki.example.test",
				MinVersion: protocol.version, MaxVersion: protocol.version,
				NextProtos: []string{"http/1.1"},
			}
			if _, err := runtimeTLSRequest(address, base); err == nil {
				t.Fatal("a request without a client certificate reached Caddy")
			}
			foreign := newTestHarness(t)
			foreignCertificate, foreignKey := foreign.issueClientCert(t, "ca6b7a2f-20be-47ea-b976-6cb3f82a9f9f", 901)
			untrusted := base.Clone()
			untrusted.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &tls.Certificate{Certificate: [][]byte{foreignCertificate.Raw}, PrivateKey: foreignKey}, nil
			}
			if _, err := runtimeTLSRequest(address, untrusted); err == nil {
				t.Fatal("a client signed by an unrelated CA reached Caddy")
			}

			clientCertificate, clientKey := h.issueClientCert(t, "e57c6bc1-1a3b-4882-9f37-1424e88383e2", 902)
			client := base.Clone()
			client.Certificates = []tls.Certificate{{Certificate: [][]byte{clientCertificate.Raw}, PrivateKey: clientKey}}
			cache := &runtimeSessionCache{}
			client.ClientSessionCache = cache
			first, err := runtimeTLSRequest(address, client)
			if err != nil || first.DidResume {
				t.Fatalf("initial trusted client handshake must succeed without resuming: resumed=%v, error=%v", first.DidResume, err)
			}
			second, err := runtimeTLSRequest(address, client)
			if err != nil || second.DidResume || cache.hasTicket() {
				t.Fatalf("Caddy must keep client-authenticated sessions nonresumable: resumed=%v, ticket=%v, error=%v", second.DidResume, cache.hasTicket(), err)
			}

			// Caddy currently disables tickets on authenticated listeners to
			// isolate virtual hosts. Exercise its provisioned verification
			// callback separately with tickets explicitly enabled in this test.
			callbackWatermark := filepath.Join(h.caddyWMDir, "resumption.json")
			resumptionAddress := runtimeResumptionListener(t, h, protocol.name, certificateFile, keyFile, callbackWatermark)
			resumptionClient := client.Clone()
			resumptionCache := &runtimeSessionCache{}
			resumptionClient.ClientSessionCache = resumptionCache
			first, err = runtimeTLSRequest(resumptionAddress, resumptionClient)
			if err != nil || first.DidResume {
				t.Fatalf("initial callback handshake failed: resumed=%v, error=%v", first.DidResume, err)
			}
			second, err = runtimeTLSRequest(resumptionAddress, resumptionClient)
			if err != nil || !second.DidResume {
				t.Fatalf("Caddy verification callback must first accept a resumed valid client: resumed=%v, error=%v", second.DidResume, err)
			}
			resumptionCache.freeze(t)

			// Publish a complete generation atomically, as the Agent does. There
			// is no Caddy restart or manual verifier reload after this switch.
			h.currentDir = filepath.Join(h.tmpDir, "generation-2")
			if err := os.Mkdir(h.currentDir, 0o700); err != nil {
				t.Fatal(err)
			}
			h.writeBundle(t, 2, 2, []*big.Int{clientCertificate.SerialNumber}, time.Now().Add(time.Hour))
			candidate := filepath.Join(h.tmpDir, "next")
			if err := os.Symlink(h.currentDir, candidate); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(candidate, current); err != nil {
				t.Fatal(err)
			}
			waitForRuntimeWatermark(t, h.caddyWMFile, 2)
			waitForRuntimeWatermark(t, callbackWatermark, 2)
			if _, err := runtimeTLSRequest(address, client); err == nil {
				t.Fatal("revoked client reached the actual Caddy listener after automatic CRL reload")
			}
			hitsBefore := resumptionCache.hitCount()
			state, err := runtimeTLSRequest(resumptionAddress, resumptionClient)
			if err == nil {
				t.Fatalf("revoked client reached Caddy with a cached session: resumed=%v", state.DidResume)
			}
			if resumptionCache.hitCount() != hitsBefore+1 {
				t.Fatal("revocation check did not offer the previously resumed TLS session")
			}
			fresh := client.Clone()
			fresh.ClientSessionCache = nil
			if _, err := runtimeTLSRequest(address, fresh); err == nil {
				t.Fatal("revoked client also succeeded with a fresh handshake")
			}
			if _, err := runtimeTLSRequest(resumptionAddress, fresh); err == nil {
				t.Fatal("revoked client succeeded with a fresh callback handshake")
			}

			// A valid second identity still reaches the same listener after the
			// update, so the failures above prove revocation, not server outage.
			healthyCertificate, healthyKey := h.issueClientCert(t, "f47ac10b-58cc-4372-a567-0e02b2c3d479", 903)
			healthy := base.Clone()
			healthy.Certificates = []tls.Certificate{{Certificate: [][]byte{healthyCertificate.Raw}, PrivateKey: healthyKey}}
			if _, err := runtimeTLSRequest(address, healthy); err != nil {
				t.Fatalf("unrevoked client failed after the CRL update: %v", err)
			}
			if _, err := runtimeTLSRequest(resumptionAddress, healthy); err != nil {
				t.Fatalf("unrevoked client failed on the callback listener after the CRL update: %v", err)
			}
		})
	}
}

func runtimeResumptionListener(t *testing.T, h *testHarness, protocol, certificateFile, keyFile, watermark string) string {
	t.Helper()
	context, cancel := caddy.NewContext(caddy.ActiveContext())
	t.Cleanup(cancel)
	caRaw, err := json.Marshal(map[string]any{"provider": "file", "pem_files": []string{filepath.Join(h.tmpDir, "current", "ca.crt")}})
	if err != nil {
		t.Fatal(err)
	}
	verifierRaw, err := json.Marshal(map[string]any{
		"verifier": "secrethub_client_auth", "bundle_dir": h.tmpDir,
		"watermark_file": watermark, "expected_ca_fingerprint": h.caFingerprintHex(),
		"poll_interval": int64(20 * time.Millisecond),
	})
	if err != nil {
		t.Fatal(err)
	}
	policies := caddytls.ConnectionPolicies{{
		ProtocolMin: protocol, ProtocolMax: protocol,
		ClientAuthentication: &caddytls.ClientAuthentication{
			Mode: "require_and_verify", CARaw: caRaw, VerifiersRaw: []json.RawMessage{verifierRaw},
		},
	}}
	if err := policies.Provision(context); err != nil {
		t.Fatalf("provision the actual Caddy client-auth verification callback: %v", err)
	}
	config := policies[0].TLSConfig.Clone()
	if !config.SessionTicketsDisabled || config.VerifyConnection == nil {
		t.Fatal("Caddy must disable authenticated tickets and install its VerifyConnection callback")
	}
	certificate, err := tls.LoadX509KeyPair(certificateFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	config.GetCertificate = nil
	config.Certificates = []tls.Certificate{certificate}
	config.NextProtos = []string{"http/1.1"}
	config.SessionTicketsDisabled = false
	var ticketKey [32]byte
	if _, err := rand.Read(ticketKey[:]); err != nil {
		t.Fatal(err)
	}
	config.SetSessionTicketKeys([][32]byte{ticketKey})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, "VERIFIED")
		}),
		ReadHeaderTimeout: time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(tls.NewListener(listener, config)) }()
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Errorf("close the callback listener: %v", err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve the callback listener: %v", err)
		}
	})
	return listener.Addr().String()
}

func assertRuntimeClientAuthConfig(t *testing.T, config []byte, caFile string, harness *testHarness) {
	t.Helper()
	var parsed struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					TLSConnectionPolicies []struct {
						ClientAuthentication struct {
							Mode   string `json:"mode"`
							CAPool struct {
								Provider string   `json:"provider"`
								PEMFiles []string `json:"pem_files"`
							} `json:"ca"`
							Verifiers []struct {
								Verifier              string `json:"verifier"`
								BundleDir             string `json:"bundle_dir"`
								WatermarkFile         string `json:"watermark_file"`
								ExpectedCAFingerprint string `json:"expected_ca_fingerprint"`
							} `json:"verifiers"`
						} `json:"client_authentication"`
					} `json:"tls_connection_policies"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(config, &parsed); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, server := range parsed.Apps.HTTP.Servers {
		for _, policy := range server.TLSConnectionPolicies {
			auth := policy.ClientAuthentication
			if len(auth.Verifiers) == 0 {
				continue
			}
			found++
			if auth.Mode != "require_and_verify" || auth.CAPool.Provider != "file" ||
				len(auth.CAPool.PEMFiles) != 1 || auth.CAPool.PEMFiles[0] != caFile || len(auth.Verifiers) != 1 {
				t.Fatal("Caddyfile adaptation changed required client verification or its file trust pool")
			}
			verifier := auth.Verifiers[0]
			if verifier.Verifier != "secrethub_client_auth" || verifier.BundleDir != harness.tmpDir ||
				verifier.WatermarkFile != harness.caddyWMFile || verifier.ExpectedCAFingerprint != harness.caFingerprintHex() {
				t.Fatal("Caddyfile adaptation lost the pinned SecretHub verifier configuration")
			}
		}
	}
	if found != 1 {
		t.Fatalf("expected exactly one verified TLS connection policy, got %d", found)
	}
}

func runtimeServerCertificate(t *testing.T, h *testHarness) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(900), Subject: pkix.Name{CommonName: "caddy-pki.example.test"},
		DNSNames: []string{"caddy-pki.example.test"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, h.caCert, &key.PublicKey, h.caKey)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certFile, keyFile := filepath.Join(directory, "server.pem"), filepath.Join(directory, "server.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustMarshalECKey(key)}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func runtimeLoopbackAddress(t *testing.T) (string, int) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return address, port
}

func runtimeTLSRequest(address string, config *tls.Config) (tls.ConnectionState, error) {
	connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp4", address, config)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return connection.ConnectionState(), err
	}
	request, _ := http.NewRequest(http.MethodGet, "https://caddy-pki.example.test/", nil)
	request.Close = true
	if err := request.Write(connection); err != nil {
		return connection.ConnectionState(), err
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), request)
	if err != nil {
		return connection.ConnectionState(), err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 32))
	if err == nil && (response.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "VERIFIED") {
		err = fmt.Errorf("unexpected Caddy response: %d %q", response.StatusCode, body)
	}
	return connection.ConnectionState(), err
}

// LoadFromDisk renames the watermark before syncing its directory and
// publishing the snapshot. Only an unlocked watermark proves the writer
// has finished the update.
func readRuntimeWatermark(path string) ([]byte, error) {
	lock, err := os.Open(path + ".lock")
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

func TestRuntimeWatermarkWaitsForPublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watermark.json")
	lock, err := os.Create(path + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRuntimeWatermark(path); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("watermark visible during publication: %v", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if data, err := readRuntimeWatermark(path); err != nil || string(data) != "{}" {
		t.Fatalf("cannot read published watermark: %v", err)
	}
}

func waitForRuntimeWatermark(t *testing.T, path string, generation int64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		data, err := readRuntimeWatermark(path)
		var watermark PersistentWatermark
		if err == nil && json.Unmarshal(data, &watermark) == nil &&
			watermark.HighestSeenGeneration == generation && watermark.HighestSeenCRLNumber == generation {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("Caddy did not automatically load the published CRL generation")
}

// Keep the pre-revocation ticket available even when crypto/tls tries to
// discard it after a failed handshake. Its use is observed independently of
// the request outcome, and the test first proves successful real resumption.
type runtimeSessionCache struct {
	mu     sync.Mutex
	key    string
	state  *tls.ClientSessionState
	frozen bool
	hits   int
}

func (c *runtimeSessionCache) Get(key string) (*tls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if key != c.key || c.state == nil {
		return nil, false
	}
	c.hits++
	return c.state, true
}

func (c *runtimeSessionCache) Put(key string, state *tls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.frozen {
		c.key, c.state = key, state
	}
}

func (c *runtimeSessionCache) freeze(t *testing.T) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == nil {
		t.Fatal("Caddy did not issue a TLS session ticket")
	}
	c.frozen = true
}

func (c *runtimeSessionCache) hitCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits
}

func (c *runtimeSessionCache) hasTicket() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state != nil
}
