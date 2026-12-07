// Go MySQL Driver - A MySQL-Driver for Go's database/sql package
//
// Copyright 2026 The Go-MySQL-Driver Authors. All rights reserved.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at http://mozilla.org/MPL/2.0/.

package mysql

import (
	"context"
	"crypto/tls"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A minimal MySQL 5.5 handshake. The tests use it only to reach the end of
// Connector.Connect; no query protocol is implemented.
var testEndpointHandshake = []byte(
	"\x48\x00\x00\x00" + // Packet header: 72-byte payload, sequence 0.
		"\x0a" + // Protocol version 10.
		"5.5.8\x00" + // NUL-terminated server version.
		"\xa5\x00\x00\x00" + // Connection ID 165.
		"<F?:Dh\"a" + // First 8 bytes of the authentication scramble.
		"\x00" + // Filler.
		"\xdf\xf7" + // Lower 2 bytes of the server capability flags.
		"\x21" + // utf8_general_ci character set.
		"\x02\x00" + // SERVER_STATUS_AUTOCOMMIT.
		"\x1f\x80" + // Upper 2 bytes of the server capability flags.
		"\x15" + // Authentication plugin data length: 21 bytes.
		"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" + // Reserved.
		"bxr/UKmc3M2@\x00" + // Remaining authentication scramble.
		"mysql_native_password", // Authentication plugin name.
)

var testEndpointOK = []byte(
	"\x07\x00\x00\x02" + // Packet header: 7-byte payload, sequence 2.
		"\x00" + // OK packet header.
		"\x00" + // Affected rows: 0.
		"\x00" + // Last insert ID: 0.
		"\x02\x00" + // SERVER_STATUS_AUTOCOMMIT.
		"\x00\x00", // Warnings: 0.
)

func testEndpointErrorPacket(seq byte, code uint16, message string) []byte {
	payload := []byte{0xff, byte(code), byte(code >> 8), '#', 'H', 'Y', '0', '0', '0'}
	payload = append(payload, message...)
	return makePacket(seq, payload)
}

func readTestPacket(r io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

type testEndpointServer struct {
	ln        net.Listener
	mode      string
	authDelay time.Duration // pause after reading the handshake response
	accepts   atomic.Int32

	mu    sync.Mutex
	conns []net.Conn
}

func startTestEndpointServer(t *testing.T, mode string) *testEndpointServer {
	return startTestEndpointServerWithDelay(t, mode, 0)
}

func startTestEndpointServerWithDelay(t *testing.T, mode string, authDelay time.Duration) *testEndpointServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testEndpointServer{ln: ln, mode: mode, authDelay: authDelay}
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range s.conns {
			_ = c.Close()
		}
	})
	go s.serve()
	return s
}

func (s *testEndpointServer) addr() string {
	return s.ln.Addr().String()
}

func (s *testEndpointServer) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.accepts.Add(1)
		s.mu.Lock()
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		go s.handle(c)
	}
}

func (s *testEndpointServer) handle(c net.Conn) {
	defer c.Close()

	switch s.mode {
	case "silent":
		_, _ = io.Copy(io.Discard, c)
		return
	case "truncated":
		_, _ = c.Write(makePacket(0, []byte{10}))
		_, _ = io.Copy(io.Discard, c)
		return
	case "partial":
		// Two bytes of a packet header, then silence.
		_, _ = c.Write([]byte{0x48, 0x00})
		_, _ = io.Copy(io.Discard, c)
		return
	}

	if _, err := c.Write(testEndpointHandshake); err != nil {
		return
	}
	if _, err := readTestPacket(c); err != nil {
		return
	}
	if s.authDelay > 0 {
		time.Sleep(s.authDelay)
	}

	switch s.mode {
	case "ok":
		_, _ = c.Write(testEndpointOK)
		_, _ = io.Copy(io.Discard, c)
	case "reject":
		_, _ = c.Write(testEndpointErrorPacket(2, 1045, "access denied"))
		_, _ = io.Copy(io.Discard, c)
	case "close":
		// Close without sending an authentication result.
	}
}

func newTestEndpointConnector(t *testing.T, cfg *Config) *connector {
	t.Helper()
	dc, err := NewConnector(cfg)
	if err != nil {
		t.Fatalf("NewConnector: %v", err)
	}
	c, ok := dc.(*connector)
	if !ok {
		t.Fatalf("NewConnector returned %T, want *connector", dc)
	}
	return c
}

func newTestEndpointConfig(endpoints []string) *Config {
	cfg := NewConfig()
	cfg.User = "test-user"
	cfg.Passwd = "test-pass"
	cfg.Endpoints = endpoints
	return cfg
}

func connectAndClose(t *testing.T, c *connector) error {
	t.Helper()
	conn, err := c.Connect(context.Background())
	if err != nil {
		return err
	}
	if err := conn.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	return nil
}

func TestParseEndpointList(t *testing.T) {
	tests := []struct {
		name    string
		raw     []string
		want    []endpoint
		wantErr bool
	}{
		{name: "nil", wantErr: true},
		{name: "empty list", raw: []string{}, wantErr: true},
		{name: "empty value", raw: []string{""}, wantErr: true},
		{name: "missing port", raw: []string{"db.example"}, wantErr: true},
		{name: "empty port", raw: []string{"db.example:"}, wantErr: true},
		{name: "port zero", raw: []string{"db.example:0"}, wantErr: true},
		{name: "port too large", raw: []string{"db.example:65536"}, wantErr: true},
		{name: "port not numeric", raw: []string{"db.example:mysql"}, wantErr: true},
		{name: "missing host", raw: []string{":3306"}, wantErr: true},
		{name: "path", raw: []string{"/tmp/mysql.sock:3306"}, wantErr: true},
		{name: "unbracketed IPv6", raw: []string{"::1:3306"}, wantErr: true},
		{name: "duplicate name case", raw: []string{"DB.example:3306", "db.example:3306"}, wantErr: true},
		{name: "duplicate port spelling", raw: []string{"db.example:3306", "db.example:03306"}, wantErr: true},
		{name: "duplicate IPv6 spelling", raw: []string{"[::1]:3306", "[0:0::1]:3306"}, wantErr: true},
		{
			name: "bracketed IPv6",
			raw:  []string{"[::1]:3306", "[2001:db8::5]:3307"},
			want: []endpoint{
				{host: "::1", port: "3306", addr: "[::1]:3306"},
				{host: "2001:db8::5", port: "3307", addr: "[2001:db8::5]:3307"},
			},
		},
		{
			name: "hostnames",
			raw:  []string{"a.example:3306", "b.example:3307"},
			want: []endpoint{
				{host: "a.example", port: "3306", addr: "a.example:3306"},
				{host: "b.example", port: "3307", addr: "b.example:3307"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseEndpointList(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseEndpointList(%q) = %v, want error", tt.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseEndpointList(%q): %v", tt.raw, err)
			}
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Fatalf("parseEndpointList(%q) = %v, want %v", tt.raw, got, tt.want)
			}
		})
	}
}

func TestParseDSNEndpoints(t *testing.T) {
	dsn := "user:pass@tcp(base.example:3306)/dbname?endpoints=a.example:3306,b.example:3307"
	cfg, err := ParseDSN(dsn)
	if err != nil {
		t.Fatalf("ParseDSN: %v", err)
	}
	if want := []string{"a.example:3306", "b.example:3307"}; fmt.Sprint(cfg.Endpoints) != fmt.Sprint(want) {
		t.Fatalf("Endpoints = %v, want %v", cfg.Endpoints, want)
	}
	if cfg.Addr != "base.example:3306" {
		t.Fatalf("Addr = %q, want base address unchanged", cfg.Addr)
	}
	if !strings.Contains(cfg.FormatDSN(), "endpoints=") {
		t.Fatalf("FormatDSN() = %q, want endpoints parameter", cfg.FormatDSN())
	}

	cfg2, err := ParseDSN(cfg.FormatDSN())
	if err != nil {
		t.Fatalf("ParseDSN(FormatDSN()): %v", err)
	}
	if fmt.Sprint(cfg2.Endpoints) != fmt.Sprint(cfg.Endpoints) {
		t.Fatalf("round-trip endpoints = %v, want %v", cfg2.Endpoints, cfg.Endpoints)
	}

	// The base address must not leak into TLS defaults when endpoints are used.
	tlsCfg, err := ParseDSN("tcp(base.example:3306)/?tls=true&endpoints=a.example:3306")
	if err != nil {
		t.Fatalf("ParseDSN tls: %v", err)
	}
	if tlsCfg.TLS == nil {
		t.Fatal("TLS config is nil")
	}
	if tlsCfg.TLS.ServerName != "" {
		t.Fatalf("TLS ServerName = %q, want empty for endpoint-derived name", tlsCfg.TLS.ServerName)
	}

	ipv6, err := ParseDSN("tcp(base.example:3306)/?endpoints=%5B::1%5D:3306,%5B2001:db8::5%5D:3307")
	if err != nil {
		t.Fatalf("ParseDSN IPv6: %v", err)
	}
	if want := []string{"[::1]:3306", "[2001:db8::5]:3307"}; fmt.Sprint(ipv6.Endpoints) != fmt.Sprint(want) {
		t.Fatalf("IPv6 Endpoints = %v, want %v", ipv6.Endpoints, want)
	}

	// Without endpoints the old single-address behavior is intact.
	plain, err := ParseDSN("tcp(db.example:3306)/dbname")
	if err != nil {
		t.Fatalf("ParseDSN plain: %v", err)
	}
	if plain.Endpoints != nil {
		t.Fatalf("Endpoints = %v, want nil", plain.Endpoints)
	}
	if strings.Contains(plain.FormatDSN(), "endpoints=") {
		t.Fatalf("FormatDSN() = %q, unexpected endpoints parameter", plain.FormatDSN())
	}
}

func TestParseDSNEndpointsInvalid(t *testing.T) {
	invalid := []string{
		"user:pass@tcp(db.example:3306)/dbname?endpoints=",
		"user:pass@tcp(db.example:3306)/dbname?endpoints=db.example",
		"user:pass@tcp(db.example:3306)/dbname?endpoints=db.example:0",
		"user:pass@tcp(db.example:3306)/dbname?endpoints=db.example:65536",
		"user:pass@tcp(db.example:3306)/dbname?endpoints=a.example:3306,a.example:3306",
		"user:pass@unix(/tmp/mysql.sock)/dbname?endpoints=a.example:3306",
		// A bare key must not silently fall back to the base address.
		"user:pass@tcp(db.example:3306)/dbname?endpoints",
		"user:pass@tcp(db.example:3306)/dbname?foo=1&endpoints",
	}
	for _, dsn := range invalid {
		if _, err := ParseDSN(dsn); err == nil {
			t.Errorf("ParseDSN(%q) did not error", dsn)
		}
	}
}

func TestParseEndpointStrategy(t *testing.T) {
	tests := []struct {
		value   string
		want    EndpointStrategy
		wantErr bool
	}{
		{value: "round-robin", want: EndpointStrategyRoundRobin},
		{value: "Round-Robin", want: EndpointStrategyRoundRobin},
		{value: "ROUND-ROBIN", want: EndpointStrategyRoundRobin},
		{value: "roundrobin", want: EndpointStrategyRoundRobin},
		{value: "RoundRobin", want: EndpointStrategyRoundRobin},
		{value: "failover", want: EndpointStrategyFailOver},
		{value: "FailOver", want: EndpointStrategyFailOver},
		{value: "FAILOVER", want: EndpointStrategyFailOver},
		{value: "", wantErr: true},
		{value: "round_robin", wantErr: true},
		{value: "round robin", wantErr: true},
		{value: "fail-over", wantErr: true},
		{value: "fo", wantErr: true},
		{value: " failover", wantErr: true},
		{value: "failover ", wantErr: true},
	}
	for _, tt := range tests {
		got, err := parseEndpointStrategy(tt.value)
		if tt.wantErr {
			if err == nil {
				t.Errorf("parseEndpointStrategy(%q) = %q, want error", tt.value, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseEndpointStrategy(%q): %v", tt.value, err)
			continue
		}
		if got != tt.want {
			t.Errorf("parseEndpointStrategy(%q) = %q, want %q", tt.value, got, tt.want)
		}
	}
}

func TestParseDSNEndpointStrategy(t *testing.T) {
	dsn := "user:pass@tcp(base.example:3306)/dbname?endpoints=a.example:3306,b.example:3307&endpointStrategy=failover"
	cfg, err := ParseDSN(dsn)
	if err != nil {
		t.Fatalf("ParseDSN: %v", err)
	}
	if cfg.EndpointStrategy != EndpointStrategyFailOver {
		t.Fatalf("EndpointStrategy = %q, want %q", cfg.EndpointStrategy, EndpointStrategyFailOver)
	}
	formatted := cfg.FormatDSN()
	if !strings.Contains(formatted, "endpointStrategy=failover") {
		t.Fatalf("FormatDSN() = %q, want explicit failover", formatted)
	}
	cfg2, err := ParseDSN(formatted)
	if err != nil {
		t.Fatalf("ParseDSN(FormatDSN()): %v", err)
	}
	if cfg2.EndpointStrategy != EndpointStrategyFailOver {
		t.Fatalf("round-trip EndpointStrategy = %q, want failover", cfg2.EndpointStrategy)
	}

	// Strategy values are matched case-insensitively.
	upper, err := ParseDSN("tcp(db.example:3306)/?endpoints=a.example:3306&endpointStrategy=FailOver")
	if err != nil {
		t.Fatalf("ParseDSN mixed-case failover: %v", err)
	}
	if upper.EndpointStrategy != EndpointStrategyFailOver {
		t.Fatalf("mixed-case failover parsed as %q", upper.EndpointStrategy)
	}

	// Accepted spellings are canonicalized. Explicit round-robin is the
	// default, so it is omitted when formatting and round-trips as the default.
	for _, value := range []string{"RoundRobin", "round-robin", "ROUND-ROBIN", "roundrobin"} {
		cfg, err := ParseDSN("tcp(db.example:3306)/?endpoints=a.example:3306&endpointStrategy=" + value)
		if err != nil {
			t.Fatalf("ParseDSN(%q): %v", value, err)
		}
		if cfg.EndpointStrategy != EndpointStrategyRoundRobin {
			t.Fatalf("endpointStrategy=%s parsed as %q, want round-robin", value, cfg.EndpointStrategy)
		}
		if strings.Contains(cfg.FormatDSN(), "endpointStrategy=") {
			t.Fatalf("FormatDSN() = %q, explicit round-robin should be omitted", cfg.FormatDSN())
		}
	}

	// Absent means the default and is not serialized.
	def, err := ParseDSN("tcp(db.example:3306)/?endpoints=a.example:3306")
	if err != nil {
		t.Fatalf("ParseDSN default: %v", err)
	}
	if def.EndpointStrategy != "" {
		t.Fatalf("default EndpointStrategy = %q, want empty", def.EndpointStrategy)
	}
	if strings.Contains(def.FormatDSN(), "endpointStrategy=") {
		t.Fatalf("FormatDSN() = %q, default strategy should be omitted", def.FormatDSN())
	}
}

func TestFormatDSNEndpointStrategyBeforeNormalization(t *testing.T) {
	cfg := NewConfig()
	cfg.Endpoints = []string{"a.example:3306", "b.example:3306"}
	cfg.EndpointStrategy = "FailOver"
	decoded, err := ParseDSN(cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	if decoded.EndpointStrategy != EndpointStrategyFailOver {
		t.Fatalf("round-trip EndpointStrategy = %q, want failover", decoded.EndpointStrategy)
	}

	cfg.EndpointStrategy = "invalid &endpointStrategy=round-robin"
	if _, err := ParseDSN(cfg.FormatDSN()); err == nil {
		t.Fatal("FormatDSN masked an invalid EndpointStrategy")
	}
}

func TestParseDSNEndpointStrategyInvalid(t *testing.T) {
	invalid := []string{
		"tcp(db.example:3306)/?endpointStrategy=",
		"tcp(db.example:3306)/?endpointStrategy=bogus",
		"tcp(db.example:3306)/?endpoints=a.example:3306&endpointStrategy=round_robin",
		// Failover requires an explicit endpoint list.
		"tcp(db.example:3306)/?endpointStrategy=failover",
		"tcp(db.example:3306)/?endpoints=&endpointStrategy=failover",
		// A bare key must not silently fall back to the default.
		"tcp(db.example:3306)/?endpointStrategy",
		"tcp(db.example:3306)/?endpoints=a.example:3306&endpointStrategy",
	}
	for _, dsn := range invalid {
		if _, err := ParseDSN(dsn); err == nil {
			t.Errorf("ParseDSN(%q) did not error", dsn)
		}
	}

	// Round-robin without a list is a no-op rather than an error.
	for _, dsn := range []string{
		"tcp(db.example:3306)/?endpointStrategy=round-robin",
		"tcp(db.example:3306)/?endpointStrategy=RoundRobin",
	} {
		if _, err := ParseDSN(dsn); err != nil {
			t.Errorf("ParseDSN(%q): %v", dsn, err)
		}
	}
}

func TestConfigEndpointStrategyValidation(t *testing.T) {
	// Failover without an explicit list is rejected by NewConnector.
	cfg := NewConfig()
	cfg.EndpointStrategy = EndpointStrategyFailOver
	if _, err := NewConnector(cfg); err == nil || !strings.Contains(err.Error(), "endpoints") {
		t.Fatalf("NewConnector without endpoints = %v, want an endpoints error", err)
	}

	// Programmatic values are canonicalized, so call order and spelling do not
	// matter.
	cfg = NewConfig()
	cfg.EndpointStrategy = EndpointStrategy("FailOver")
	cfg.Endpoints = []string{"a.example:3306", "b.example:3307"}
	dc, err := NewConnector(cfg)
	if err != nil {
		t.Fatalf("NewConnector: %v", err)
	}
	c, ok := dc.(*connector)
	if !ok {
		t.Fatalf("NewConnector returned %T, want *connector", dc)
	}
	if c.endpoints == nil || c.endpoints.strategy != EndpointStrategyFailOver {
		t.Fatalf("selector strategy = %v, want failover", c.endpoints)
	}

	// Unknown programmatic values are configuration errors.
	cfg = NewConfig()
	cfg.Endpoints = []string{"a.example:3306"}
	cfg.EndpointStrategy = EndpointStrategy("bogus")
	if _, err := NewConnector(cfg); err == nil || !strings.Contains(err.Error(), "endpointStrategy") {
		t.Fatalf("NewConnector with invalid strategy = %v, want a configuration error", err)
	}

	// Explicit round-robin without a list is a no-op.
	cfg = NewConfig()
	cfg.EndpointStrategy = EndpointStrategyRoundRobin
	if _, err := NewConnector(cfg); err != nil {
		t.Fatalf("NewConnector explicit round-robin without endpoints: %v", err)
	}
}

func TestConfigCloneEndpoints(t *testing.T) {
	cfg := NewConfig()
	cfg.Endpoints = []string{"a.example:3306", "b.example:3307"}
	clone := cfg.Clone()
	cfg.Endpoints[0] = "changed.example:3306"
	if clone.Endpoints[0] != "a.example:3306" {
		t.Fatalf("Clone() shares Endpoints: %v", clone.Endpoints)
	}
}

func TestEndpointTLSConfigForSelectedHost(t *testing.T) {
	cfg := NewConfig()
	cfg.TLS = &tls.Config{}
	tlsCfg := tlsConfigForEndpoint(cfg, "db.example")
	if tlsCfg == cfg.TLS {
		t.Fatal("tlsConfigForEndpoint mutated the shared Config")
	}
	if tlsCfg.ServerName != "db.example" {
		t.Fatalf("ServerName = %q, want db.example", tlsCfg.ServerName)
	}
	if cfg.TLS.ServerName != "" {
		t.Fatalf("original TLS ServerName = %q, want empty", cfg.TLS.ServerName)
	}

	cfg.TLS.ServerName = "explicit.example"
	if got := tlsConfigForEndpoint(cfg, "db.example"); got.ServerName != "explicit.example" {
		t.Fatalf("explicit ServerName = %q, want explicit.example", got.ServerName)
	}

	cfg.TLS = &tls.Config{InsecureSkipVerify: true}
	if got := tlsConfigForEndpoint(cfg, "db.example"); got.ServerName != "" {
		t.Fatalf("InsecureSkipVerify ServerName = %q, want empty", got.ServerName)
	}

	if got := tlsConfigForEndpoint(&Config{}, "db.example"); got != nil {
		t.Fatalf("nil TLS config = %v, want nil", got)
	}

	cfg.TLS = &tls.Config{}
	if got := tlsConfigForEndpoint(cfg, "fe80::1%eth0"); got.ServerName != "fe80::1" {
		t.Fatalf("IPv6 zone ServerName = %q, want fe80::1", got.ServerName)
	}
}

func TestEncodeConnectionAttributesForHost(t *testing.T) {
	cfg := NewConfig()
	cfg.Addr = "base.example:3306"
	attrs := encodeConnectionAttributesForHost(cfg, "selected.example")
	if !strings.Contains(attrs, "selected.example") {
		t.Fatalf("attributes do not contain selected host: %q", attrs)
	}
	if strings.Contains(attrs, "base.example") {
		t.Fatalf("attributes contain base host: %q", attrs)
	}
}

func TestEndpointSelectorRoundRobin(t *testing.T) {
	sel, err := newEndpointSelector([]string{"a.example:1", "b.example:2", "c.example:3"}, EndpointStrategyRoundRobin)
	if err != nil {
		t.Fatal(err)
	}
	want := [][]int{{0, 1, 2}, {1, 2, 0}, {2, 0, 1}, {0, 1, 2}}
	for i, w := range want {
		order, available := sel.beginRoute()
		if !available {
			t.Fatalf("route %d: no endpoint available", i)
		}
		if fmt.Sprint(order) != fmt.Sprint(w) {
			t.Fatalf("route %d order = %v, want %v", i, order, w)
		}
	}
}

func TestEndpointSelectorCoolingAndRecovery(t *testing.T) {
	now := time.Unix(1000, 0)
	sel, err := newEndpointSelector([]string{"a.example:1", "b.example:2", "c.example:3"}, EndpointStrategyRoundRobin)
	if err != nil {
		t.Fatal(err)
	}
	sel.now = func() time.Time { return now }

	sel.cool(0)
	order, available := sel.beginRoute() // starts at 0, skips cooling 0
	if !available {
		t.Fatal("no endpoint available")
	}
	if fmt.Sprint(order) != fmt.Sprint([]int{1, 2}) {
		t.Fatalf("order = %v, want [1 2]", order)
	}

	now = now.Add(defaultEndpointCooldown + time.Millisecond)
	order, available = sel.beginRoute() // starts at 1, 0 is eligible again
	if !available {
		t.Fatal("no endpoint available after cooldown")
	}
	if fmt.Sprint(order) != fmt.Sprint([]int{1, 2, 0}) {
		t.Fatalf("order = %v, want [1 2 0]", order)
	}

	sel.cool(0)
	sel.cool(1)
	sel.cool(2)
	order, available = sel.beginRoute()
	if available || len(order) != 0 {
		t.Fatalf("all cooling: order=%v available=%t, want empty false", order, available)
	}
}

func TestEndpointSelectorFailOverPriority(t *testing.T) {
	now := time.Unix(3000, 0)
	sel, err := newEndpointSelector([]string{"a.example:1", "b.example:2", "c.example:3"}, EndpointStrategyFailOver)
	if err != nil {
		t.Fatal(err)
	}
	sel.now = func() time.Time { return now }

	// Every route starts at the highest-priority endpoint: no rotating cursor.
	for i := range 3 {
		order, available := sel.beginRoute()
		if !available {
			t.Fatalf("route %d: no endpoint available", i)
		}
		if fmt.Sprint(order) != fmt.Sprint([]int{0, 1, 2}) {
			t.Fatalf("route %d order = %v, want [0 1 2]", i, order)
		}
	}

	// A cooling first endpoint is skipped but not forgotten.
	sel.cool(0)
	order, available := sel.beginRoute()
	if !available {
		t.Fatal("no endpoint available after cooling the first")
	}
	if fmt.Sprint(order) != fmt.Sprint([]int{1, 2}) {
		t.Fatalf("order = %v, want [1 2]", order)
	}

	// A cooling lower-priority endpoint does not hide a healthy higher one.
	now = now.Add(defaultEndpointCooldown + time.Millisecond)
	sel.cool(2)
	order, available = sel.beginRoute()
	if !available {
		t.Fatal("no endpoint available")
	}
	if fmt.Sprint(order) != fmt.Sprint([]int{0, 1}) {
		t.Fatalf("order = %v, want [0 1]", order)
	}

	// After the cooldown the first endpoint is tried first again.
	now = now.Add(defaultEndpointCooldown + time.Millisecond)
	order, available = sel.beginRoute()
	if !available {
		t.Fatal("no endpoint available after cooldown")
	}
	if fmt.Sprint(order) != fmt.Sprint([]int{0, 1, 2}) {
		t.Fatalf("order = %v, want [0 1 2]", order)
	}
}

func TestEndpointsRoundRobinAcrossConnections(t *testing.T) {
	first := startTestEndpointServer(t, "ok")
	second := startTestEndpointServer(t, "ok")
	c := newTestEndpointConnector(t, newTestEndpointConfig([]string{first.addr(), second.addr()}))

	var got []string
	for range 4 {
		beforeFirst := first.accepts.Load()
		beforeSecond := second.accepts.Load()
		if err := connectAndClose(t, c); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		switch {
		case first.accepts.Load() == beforeFirst+1 && second.accepts.Load() == beforeSecond:
			got = append(got, "first")
		case second.accepts.Load() == beforeSecond+1 && first.accepts.Load() == beforeFirst:
			got = append(got, "second")
		default:
			t.Fatalf("unexpected accept counts first=%d second=%d", first.accepts.Load(), second.accepts.Load())
		}
	}
	if want := "first second first second"; strings.Join(got, " ") != want {
		t.Fatalf("connection order = %q, want %q", strings.Join(got, " "), want)
	}
}

func TestEndpointsFailOverUsesFirstForNewConnections(t *testing.T) {
	first := startTestEndpointServer(t, "ok")
	second := startTestEndpointServer(t, "ok")
	cfg := newTestEndpointConfig([]string{first.addr(), second.addr()})
	cfg.EndpointStrategy = EndpointStrategyFailOver
	c := newTestEndpointConnector(t, cfg)

	for i := range 4 {
		if err := connectAndClose(t, c); err != nil {
			t.Fatalf("Connect #%d: %v", i+1, err)
		}
	}
	if first.accepts.Load() != 4 {
		t.Fatalf("first accepts = %d, want 4", first.accepts.Load())
	}
	if second.accepts.Load() != 0 {
		t.Fatalf("second accepts = %d, want 0", second.accepts.Load())
	}
}

func TestEndpointsExplicitRoundRobinUnchanged(t *testing.T) {
	first := startTestEndpointServer(t, "ok")
	second := startTestEndpointServer(t, "ok")
	cfg := newTestEndpointConfig([]string{first.addr(), second.addr()})
	cfg.EndpointStrategy = EndpointStrategyRoundRobin
	c := newTestEndpointConnector(t, cfg)

	var got []string
	for range 4 {
		beforeFirst := first.accepts.Load()
		beforeSecond := second.accepts.Load()
		if err := connectAndClose(t, c); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		switch {
		case first.accepts.Load() == beforeFirst+1 && second.accepts.Load() == beforeSecond:
			got = append(got, "first")
		case second.accepts.Load() == beforeSecond+1 && first.accepts.Load() == beforeFirst:
			got = append(got, "second")
		default:
			t.Fatalf("unexpected accept counts first=%d second=%d", first.accepts.Load(), second.accepts.Load())
		}
	}
	if want := "first second first second"; strings.Join(got, " ") != want {
		t.Fatalf("connection order = %q, want %q", strings.Join(got, " "), want)
	}
}

func TestEndpointsFailOverFallbackAfterCooldown(t *testing.T) {
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	alive := startTestEndpointServer(t, "ok")

	var mu sync.Mutex
	dials := map[string]int{}
	cfg := newTestEndpointConfig([]string{deadAddr, alive.addr()})
	cfg.EndpointStrategy = EndpointStrategyFailOver
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dials[addr]++
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	c := newTestEndpointConnector(t, cfg)
	c.endpoints.attemptTimeout = 200 * time.Millisecond
	c.endpoints.routingTimeout = time.Second

	now := time.Unix(4000, 0)
	c.endpoints.now = func() time.Time { return now }

	// First connection: the priority candidate fails, the second succeeds.
	if err := connectAndClose(t, c); err != nil {
		t.Fatalf("Connect #1: %v", err)
	}
	// While the first candidate cools, new connections go straight to the
	// second.
	for i := 2; i <= 3; i++ {
		if err := connectAndClose(t, c); err != nil {
			t.Fatalf("Connect #%d: %v", i, err)
		}
	}

	mu.Lock()
	deadDials := dials[deadAddr]
	aliveDials := dials[alive.addr()]
	mu.Unlock()
	if deadDials != 1 {
		t.Fatalf("dead endpoint dialed %d times while cooling, want 1", deadDials)
	}
	if aliveDials != 3 {
		t.Fatalf("alive endpoint dialed %d times, want 3", aliveDials)
	}

	// After the cooldown, a new physical connection tries the first candidate
	// again before falling back. Existing sessions are not touched.
	now = now.Add(defaultEndpointCooldown + time.Millisecond)
	if err := connectAndClose(t, c); err != nil {
		t.Fatalf("Connect #4: %v", err)
	}

	mu.Lock()
	deadDials = dials[deadAddr]
	aliveDials = dials[alive.addr()]
	mu.Unlock()
	if deadDials != 2 {
		t.Fatalf("dead endpoint dialed %d times after cooldown, want 2", deadDials)
	}
	if aliveDials != 4 {
		t.Fatalf("alive endpoint dialed %d times after cooldown, want 4", aliveDials)
	}
}

func TestEndpointsFailoverAndCooldown(t *testing.T) {
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	alive := startTestEndpointServer(t, "ok")

	var mu sync.Mutex
	dials := map[string]int{}
	cfg := newTestEndpointConfig([]string{deadAddr, alive.addr()})
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dials[addr]++
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	c := newTestEndpointConnector(t, cfg)
	c.endpoints.attemptTimeout = 200 * time.Millisecond
	c.endpoints.routingTimeout = time.Second

	now := time.Unix(2000, 0)
	c.endpoints.now = func() time.Time { return now }

	// First connection: dead candidate fails, alive candidate succeeds.
	if err := connectAndClose(t, c); err != nil {
		t.Fatalf("Connect #1: %v", err)
	}
	// Second: cursor starts at alive.
	if err := connectAndClose(t, c); err != nil {
		t.Fatalf("Connect #2: %v", err)
	}
	// Third: cursor starts at the dead endpoint, but it is cooling down.
	if err := connectAndClose(t, c); err != nil {
		t.Fatalf("Connect #3: %v", err)
	}

	mu.Lock()
	deadDials := dials[deadAddr]
	aliveDials := dials[alive.addr()]
	mu.Unlock()
	if deadDials != 1 {
		t.Fatalf("dead endpoint dialed %d times while cooling, want 1", deadDials)
	}
	if aliveDials != 3 {
		t.Fatalf("alive endpoint dialed %d times, want 3", aliveDials)
	}

	// After the cooldown expires the dead endpoint is eligible again.
	now = now.Add(defaultEndpointCooldown + time.Millisecond)
	if err := connectAndClose(t, c); err != nil {
		t.Fatalf("Connect #4: %v", err)
	}
	if err := connectAndClose(t, c); err != nil {
		t.Fatalf("Connect #5: %v", err)
	}

	mu.Lock()
	deadDials = dials[deadAddr]
	mu.Unlock()
	if deadDials != 2 {
		t.Fatalf("dead endpoint dialed %d times after cooldown, want 2", deadDials)
	}
}

func TestEndpointsAcceptedButNoGreeting(t *testing.T) {
	silent := startTestEndpointServer(t, "silent")
	alive := startTestEndpointServer(t, "ok")
	c := newTestEndpointConnector(t, newTestEndpointConfig([]string{silent.addr(), alive.addr()}))
	c.endpoints.attemptTimeout = 150 * time.Millisecond
	c.endpoints.routingTimeout = time.Second

	start := time.Now()
	if err := connectAndClose(t, c); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Connect took %v, want close to the attempt budget", elapsed)
	}
	if silent.accepts.Load() == 0 {
		t.Fatal("silent endpoint was not dialed")
	}
	if alive.accepts.Load() != 1 {
		t.Fatalf("alive endpoint accepts = %d, want 1", alive.accepts.Load())
	}
}

func TestEndpointsGreetingFailureRetainsReadCause(t *testing.T) {
	silent := startTestEndpointServer(t, "silent")
	c := newTestEndpointConnector(t, newTestEndpointConfig([]string{silent.addr()}))
	c.endpoints.attemptTimeout = 100 * time.Millisecond
	c.endpoints.routingTimeout = time.Second

	_, err := c.Connect(context.Background())
	if err == nil {
		t.Fatal("Connect succeeded, want error")
	}
	// readPacket replaces the transport error with ErrInvalidConn; the timeout
	// that actually ended the attempt must still be visible.
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("error = %v, want the underlying read timeout", err)
	}
	if !errors.Is(err, ErrInvalidConn) {
		t.Fatalf("error = %v, want ErrInvalidConn preserved", err)
	}
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, errBadConnNoWrite) {
		t.Fatalf("error must not be retryable by database/sql: %v", err)
	}
}

func TestEndpointsRoutingBudgetStopsAfterGreeting(t *testing.T) {
	slow := startTestEndpointServerWithDelay(t, "ok", 500*time.Millisecond)
	c := newTestEndpointConnector(t, newTestEndpointConfig([]string{slow.addr()}))
	// Both routing budgets expire while the server is authenticating. They only
	// cover dialing and the greeting, so Connect must still succeed.
	c.endpoints.attemptTimeout = 200 * time.Millisecond
	c.endpoints.routingTimeout = 200 * time.Millisecond

	start := time.Now()
	if err := connectAndClose(t, c); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
		t.Fatalf("Connect took %v, want authentication to outlive the routing budgets", elapsed)
	}
}

func TestEndpointsReadTimeoutAppliesAfterGreeting(t *testing.T) {
	slow := startTestEndpointServerWithDelay(t, "ok", 500*time.Millisecond)
	cfg := newTestEndpointConfig([]string{slow.addr()})
	cfg.ReadTimeout = 100 * time.Millisecond
	c := newTestEndpointConnector(t, cfg)
	// Keep the routing budgets out of the way so only ReadTimeout can stop the
	// post-greeting read.
	c.endpoints.attemptTimeout = 5 * time.Second
	c.endpoints.routingTimeout = 5 * time.Second

	start := time.Now()
	_, err := c.Connect(context.Background())
	if err == nil {
		t.Fatal("Connect succeeded, want ReadTimeout during authentication")
	}
	if !errors.Is(err, ErrInvalidConn) {
		t.Fatalf("error = %v, want ErrInvalidConn", err)
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("Connect took %v, want ReadTimeout to stop authentication", elapsed)
	}
}

func TestEndpointsRoutingBudget(t *testing.T) {
	first := startTestEndpointServer(t, "silent")
	second := startTestEndpointServer(t, "silent")
	c := newTestEndpointConnector(t, newTestEndpointConfig([]string{first.addr(), second.addr()}))
	c.endpoints.attemptTimeout = time.Second
	c.endpoints.routingTimeout = 150 * time.Millisecond

	start := time.Now()
	_, err := c.Connect(context.Background())
	if err == nil {
		t.Fatal("Connect succeeded, want routing budget error")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Connect took %v, want close to the routing budget", elapsed)
	}
	var endpointErr *endpointConnectError
	if !errors.As(err, &endpointErr) {
		t.Fatalf("error = %T %v, want *endpointConnectError", err, err)
	}
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, errBadConnNoWrite) {
		t.Fatalf("all-down error must not be retryable by database/sql: %v", err)
	}
	if first.accepts.Load() != 1 || second.accepts.Load() != 0 {
		t.Fatalf("accepts first=%d second=%d, want 1 and 0", first.accepts.Load(), second.accepts.Load())
	}
}

func TestEndpointsAllCoolingFailsFast(t *testing.T) {
	var dials atomic.Int32
	cfg := newTestEndpointConfig([]string{"a.example:3306", "b.example:3307"})
	cfg.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("must not dial")
	}
	c := newTestEndpointConnector(t, cfg)
	c.endpoints.now = func() time.Time { return time.Unix(3000, 0) }
	c.endpoints.cool(0)
	c.endpoints.cool(1)

	_, err := c.Connect(context.Background())
	if err == nil {
		t.Fatal("Connect succeeded, want all-cooling error")
	}
	if dials.Load() != 0 {
		t.Fatalf("dialed %d times while all endpoints were cooling", dials.Load())
	}
	var endpointErr *endpointConnectError
	if !errors.As(err, &endpointErr) {
		t.Fatalf("error = %T %v, want *endpointConnectError", err, err)
	}
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, errBadConnNoWrite) {
		t.Fatalf("all-cooling error must not be retryable by database/sql: %v", err)
	}
}

func TestEndpointsNoFailoverOnServerRejection(t *testing.T) {
	rejecting := startTestEndpointServer(t, "reject")
	alive := startTestEndpointServer(t, "ok")
	c := newTestEndpointConnector(t, newTestEndpointConfig([]string{rejecting.addr(), alive.addr()}))

	_, err := c.Connect(context.Background())
	var mysqlErr *MySQLError
	if !errors.As(err, &mysqlErr) {
		t.Fatalf("error = %T %v, want *MySQLError", err, err)
	}
	if mysqlErr.Number != 1045 {
		t.Fatalf("error number = %d, want 1045", mysqlErr.Number)
	}
	if alive.accepts.Load() != 0 {
		t.Fatalf("second endpoint was dialed after server rejection: %d", alive.accepts.Load())
	}
}

func TestEndpointsNoFailoverOnMalformedGreeting(t *testing.T) {
	malformed := startTestEndpointServer(t, "truncated")
	alive := startTestEndpointServer(t, "ok")
	c := newTestEndpointConnector(t, newTestEndpointConfig([]string{malformed.addr(), alive.addr()}))

	_, err := c.Connect(context.Background())
	if !errors.Is(err, ErrMalformPkt) {
		t.Fatalf("error = %v, want ErrMalformPkt", err)
	}
	if alive.accepts.Load() != 0 {
		t.Fatalf("second endpoint was dialed after malformed greeting: %d", alive.accepts.Load())
	}
}

func TestEndpointsNoFailoverOnPartialGreetingTimeout(t *testing.T) {
	partial := startTestEndpointServer(t, "partial")
	alive := startTestEndpointServer(t, "ok")
	c := newTestEndpointConnector(t, newTestEndpointConfig([]string{partial.addr(), alive.addr()}))
	c.endpoints.attemptTimeout = 100 * time.Millisecond
	c.endpoints.routingTimeout = time.Second

	_, err := c.Connect(context.Background())
	if !errors.Is(err, ErrInvalidConn) {
		t.Fatalf("error = %v, want ErrInvalidConn", err)
	}
	if alive.accepts.Load() != 0 {
		t.Fatalf("second endpoint was dialed after a partial greeting: %d", alive.accepts.Load())
	}
}

func TestEndpointsNoFailoverOnTLSFailure(t *testing.T) {
	noTLS := startTestEndpointServer(t, "ok")
	alive := startTestEndpointServer(t, "ok")
	cfg := newTestEndpointConfig([]string{noTLS.addr(), alive.addr()})
	cfg.TLSConfig = "true"
	c := newTestEndpointConnector(t, cfg)

	_, err := c.Connect(context.Background())
	if !errors.Is(err, ErrNoTLS) {
		t.Fatalf("error = %v, want ErrNoTLS", err)
	}
	if alive.accepts.Load() != 0 {
		t.Fatalf("second endpoint was dialed after TLS failure: %d", alive.accepts.Load())
	}
}

func TestEndpointsCancellation(t *testing.T) {
	silent := startTestEndpointServer(t, "silent")
	c := newTestEndpointConnector(t, newTestEndpointConfig([]string{silent.addr()}))
	c.endpoints.attemptTimeout = time.Second
	c.endpoints.routingTimeout = time.Second
	c.endpoints.now = func() time.Time { return time.Unix(4000, 0) }

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := c.Connect(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want context.DeadlineExceeded", err)
	}
	c.endpoints.mu.Lock()
	cooling := !c.endpoints.coolingUntil[0].IsZero()
	c.endpoints.mu.Unlock()
	if cooling {
		t.Fatal("caller cancellation marked the endpoint unhealthy")
	}

	// A context canceled before dialing performs no I/O.
	cancelled, cancel2 := context.WithCancel(context.Background())
	cancel2()
	before := silent.accepts.Load()
	if _, err := c.Connect(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if silent.accepts.Load() != before {
		t.Fatal("pre-canceled context still dialed an endpoint")
	}
}

// cancelOnReadDeadlineClear simulates the watcher closing the connection while
// the routing read deadline is being cleared after a successful greeting.
type cancelOnReadDeadlineClear struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *cancelOnReadDeadlineClear) SetReadDeadline(t time.Time) error {
	if !t.IsZero() {
		return c.Conn.SetReadDeadline(t)
	}
	c.cancel()
	return net.ErrClosed
}

func TestEndpointsDeadlineClearPrefersContextCancel(t *testing.T) {
	server := startTestEndpointServer(t, "ok")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := newTestEndpointConfig([]string{server.addr()})
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &cancelOnReadDeadlineClear{Conn: conn, cancel: cancel}, nil
	}
	c := newTestEndpointConnector(t, cfg)

	if _, err := c.Connect(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}

func TestEndpointsDialErrBadConnNotPropagated(t *testing.T) {
	for _, dialErr := range []error{driver.ErrBadConn, errBadConnNoWrite} {
		cfg := newTestEndpointConfig([]string{"a.example:3306", "b.example:3307"})
		cfg.DialFunc = func(context.Context, string, string) (net.Conn, error) {
			return nil, dialErr
		}
		c := newTestEndpointConnector(t, cfg)

		_, err := c.Connect(context.Background())
		if err == nil {
			t.Fatalf("Connect with %v succeeded", dialErr)
		}
		if errors.Is(err, driver.ErrBadConn) || errors.Is(err, errBadConnNoWrite) {
			t.Fatalf("multi-endpoint error propagated %v: %v", dialErr, err)
		}
	}
}

func TestEndpointsConcurrentConnections(t *testing.T) {
	first := startTestEndpointServer(t, "ok")
	second := startTestEndpointServer(t, "ok")
	c := newTestEndpointConnector(t, newTestEndpointConfig([]string{first.addr(), second.addr()}))

	const workers = 16
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := c.Connect(context.Background())
			if err != nil {
				errs <- err
				return
			}
			if err := conn.Close(); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("Connect: %v", err)
	}

	total := first.accepts.Load() + second.accepts.Load()
	if total != workers {
		t.Fatalf("total accepts = %d, want %d", total, workers)
	}
}

func TestSingleEndpointBehaviorUnchanged(t *testing.T) {
	server := startTestEndpointServer(t, "ok")
	cfg := NewConfig()
	cfg.User = "test-user"
	cfg.Passwd = "test-pass"
	cfg.Addr = server.addr()
	c := newTestEndpointConnector(t, cfg)

	if err := connectAndClose(t, c); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if server.accepts.Load() != 1 {
		t.Fatalf("server accepts = %d, want 1", server.accepts.Load())
	}
}

func TestEndpointsBeforeConnectCannotChangeCandidates(t *testing.T) {
	first := startTestEndpointServer(t, "ok")
	second := startTestEndpointServer(t, "ok")

	cfg := newTestEndpointConfig([]string{first.addr()})
	cfg.beforeConnect = func(_ context.Context, cfg *Config) error {
		cfg.Endpoints = []string{second.addr()}
		return nil
	}
	c := newTestEndpointConnector(t, cfg)

	if _, err := c.Connect(context.Background()); err == nil || !strings.Contains(err.Error(), "BeforeConnect") {
		t.Fatalf("Connect error = %v, want a BeforeConnect endpoints error", err)
	}
	if first.accepts.Load()+second.accepts.Load() != 0 {
		t.Fatalf("dialed after BeforeConnect changed the candidates: first=%d second=%d", first.accepts.Load(), second.accepts.Load())
	}

	// Addr is ignored in endpoint mode; changing it alone must not redirect the
	// connection or fail.
	cfg2 := newTestEndpointConfig([]string{first.addr()})
	cfg2.beforeConnect = func(_ context.Context, cfg *Config) error {
		cfg.Addr = second.addr()
		return nil
	}
	c2 := newTestEndpointConnector(t, cfg2)
	if err := connectAndClose(t, c2); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if first.accepts.Load() != 1 || second.accepts.Load() != 0 {
		t.Fatalf("accepts first=%d second=%d, want the configured endpoint only", first.accepts.Load(), second.accepts.Load())
	}
}

func TestEndpointsBeforeConnectCannotChangeStrategy(t *testing.T) {
	first := startTestEndpointServer(t, "ok")
	second := startTestEndpointServer(t, "ok")

	cfg := newTestEndpointConfig([]string{first.addr(), second.addr()})
	cfg.beforeConnect = func(_ context.Context, cfg *Config) error {
		cfg.EndpointStrategy = EndpointStrategyFailOver
		return nil
	}
	c := newTestEndpointConnector(t, cfg)
	if _, err := c.Connect(context.Background()); err == nil || !strings.Contains(err.Error(), "EndpointStrategy") {
		t.Fatalf("Connect error = %v, want a BeforeConnect strategy error", err)
	}
	if first.accepts.Load()+second.accepts.Load() != 0 {
		t.Fatalf("dialed after BeforeConnect changed the strategy: first=%d second=%d", first.accepts.Load(), second.accepts.Load())
	}

	// Spelling the default round-robin explicitly is not a change.
	cfg2 := newTestEndpointConfig([]string{first.addr(), second.addr()})
	cfg2.beforeConnect = func(_ context.Context, cfg *Config) error {
		cfg.EndpointStrategy = EndpointStrategyRoundRobin
		return nil
	}
	c2 := newTestEndpointConnector(t, cfg2)
	if err := connectAndClose(t, c2); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if first.accepts.Load() != 1 || second.accepts.Load() != 0 {
		t.Fatalf("accepts first=%d second=%d, want the default round-robin order", first.accepts.Load(), second.accepts.Load())
	}
}

func TestEndpointsEnv(t *testing.T) {
	raw := os.Getenv("MYSQL_TEST_ENDPOINTS")
	if raw == "" {
		t.Skip("set MYSQL_TEST_ENDPOINTS=host:port,host:port to run against real servers")
	}

	cfg := NewConfig()
	cfg.User = os.Getenv("MYSQL_TEST_USER")
	if cfg.User == "" {
		cfg.User = "root"
	}
	cfg.Passwd = os.Getenv("MYSQL_TEST_PASS")
	cfg.DBName = os.Getenv("MYSQL_TEST_DBNAME")
	cfg.Endpoints = strings.Split(raw, ",")

	connector, err := NewConnector(cfg)
	if err != nil {
		t.Fatalf("NewConnector: %v", err)
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	db.SetMaxIdleConns(0)
	db.SetMaxOpenConns(1)

	for i := range cfg.Endpoints {
		var one int
		if err := db.QueryRowContext(context.Background(), "SELECT 1").Scan(&one); err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
		if one != 1 {
			t.Fatalf("query %d returned %d, want 1", i, one)
		}
	}
}
