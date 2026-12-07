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
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// A single endpoint gets this long to accept the TCP connection and send
	// the initial handshake. Authentication and initialization are not covered.
	defaultEndpointAttemptTimeout = 2 * time.Second
	// All endpoints together get this long for a single routing decision.
	defaultEndpointRoutingTimeout = 5 * time.Second
	// A failed endpoint is skipped for this long.
	defaultEndpointCooldown = time.Second
)

// EndpointStrategy selects how each new physical connection chooses from
// [Config.Endpoints].
type EndpointStrategy string

const (
	// EndpointStrategyRoundRobin starts each new physical connection at the next
	// endpoint and fails over to the following candidates. It is the default.
	EndpointStrategyRoundRobin EndpointStrategy = "round-robin"

	// EndpointStrategyFailOver always tries the endpoints in their configured
	// priority order, skipping candidates that are still cooling down. It
	// requires a non-empty [Config.Endpoints] list.
	EndpointStrategyFailOver EndpointStrategy = "failover"
)

// parseEndpointStrategy validates and canonicalizes one strategy spelling. The
// canonical values are "round-robin" and "failover". Matching is case
// insensitive and "RoundRobin" (read as "roundrobin") is also accepted; no
// other aliases or surrounding whitespace are recognized.
func parseEndpointStrategy(value string) (EndpointStrategy, error) {
	switch strings.ToLower(value) {
	case string(EndpointStrategyRoundRobin), "roundrobin":
		return EndpointStrategyRoundRobin, nil
	case string(EndpointStrategyFailOver):
		return EndpointStrategyFailOver, nil
	default:
		return "", fmt.Errorf("mysql: invalid endpointStrategy value %q: must be \"round-robin\" or \"failover\"", value)
	}
}

// normalizedEndpointStrategy maps the zero value to the default round-robin
// strategy and canonicalizes any other accepted spelling.
func normalizedEndpointStrategy(value EndpointStrategy) (EndpointStrategy, error) {
	if value == "" {
		return EndpointStrategyRoundRobin, nil
	}
	return parseEndpointStrategy(string(value))
}

// endpoint is a validated "host:port" candidate.
type endpoint struct {
	host string
	port string
	addr string
}

// validateEndpoints checks the explicitly configured endpoint list. A nil list
// means the feature is disabled; an empty non-nil list is invalid.
func validateEndpoints(cfg *Config) error {
	if strings.HasPrefix(cfg.Net, "unix") {
		return errors.New("mysql: endpoints cannot be used with a unix network")
	}
	_, err := parseEndpointList(cfg.Endpoints)
	return err
}

func parseEndpointList(raw []string) ([]endpoint, error) {
	if len(raw) == 0 {
		return nil, errors.New("mysql: endpoints: at least one endpoint is required")
	}

	endpoints := make([]endpoint, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		ep, err := parseEndpoint(item)
		if err != nil {
			return nil, err
		}
		key := canonicalEndpointKey(ep)
		if _, ok := seen[key]; ok {
			return nil, fmt.Errorf("mysql: endpoints: duplicate endpoint %q", ep.addr)
		}
		seen[key] = struct{}{}
		endpoints = append(endpoints, ep)
	}
	return endpoints, nil
}

func parseEndpoint(raw string) (endpoint, error) {
	if raw == "" {
		return endpoint{}, errors.New("mysql: endpoints: empty endpoint")
	}

	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return endpoint{}, fmt.Errorf("mysql: endpoints: invalid endpoint %q: %w", raw, err)
	}
	if host == "" {
		return endpoint{}, fmt.Errorf("mysql: endpoints: endpoint %q has no host", raw)
	}
	// Reject paths, including unix socket paths that were passed in the list.
	if strings.ContainsAny(host, "/\\") {
		return endpoint{}, fmt.Errorf("mysql: endpoints: endpoint %q is not a TCP host:port address", raw)
	}

	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return endpoint{}, fmt.Errorf("mysql: endpoints: endpoint %q has invalid port %q", raw, port)
	}

	port = strconv.Itoa(p)
	return endpoint{
		host: host,
		port: port,
		addr: net.JoinHostPort(host, port),
	}, nil
}

// canonicalHost normalizes a host for duplicate detection. DNS names are
// case-insensitive and IP literals have several equivalent spellings.
func canonicalHost(host string) string {
	h, zone := host, ""
	if i := strings.LastIndexByte(host, '%'); i >= 0 {
		h, zone = host[:i], host[i:]
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String() + zone
	}
	return strings.ToLower(host)
}

func canonicalEndpointKey(ep endpoint) string {
	return canonicalHost(ep.host) + "\x00" + ep.port
}

// endpointServerName strips an IPv6 zone from a host; zones are transport
// scoped and are not valid in TLS server names.
func endpointServerName(host string) string {
	if i := strings.LastIndexByte(host, '%'); i >= 0 {
		return host[:i]
	}
	return host
}

// tlsConfigForEndpoint returns the TLS configuration for a connection to host.
// An explicitly configured ServerName is preserved. Otherwise a name is
// derived from the selected endpoint without mutating the shared Config.
func tlsConfigForEndpoint(cfg *Config, host string) *tls.Config {
	tlsConfig := cfg.TLS
	if tlsConfig != nil && host != "" && !tlsConfig.InsecureSkipVerify && tlsConfig.ServerName == "" {
		tlsConfig = tlsConfig.Clone()
		tlsConfig.ServerName = endpointServerName(host)
	}
	return tlsConfig
}

// endpointSelector holds the round-robin cursor and per-endpoint cooldowns.
// It is owned by a connector, so its state is scoped to that reusable
// connector/options pair. Locks are held only for in-memory state.
type endpointSelector struct {
	endpoints      []endpoint
	strategy       EndpointStrategy
	attemptTimeout time.Duration
	routingTimeout time.Duration
	cooldown       time.Duration
	now            func() time.Time

	next         atomic.Uint64
	mu           sync.Mutex
	coolingUntil []time.Time
}

func newEndpointSelector(raw []string, strategy EndpointStrategy) (*endpointSelector, error) {
	endpoints, err := parseEndpointList(raw)
	if err != nil {
		return nil, err
	}
	strategy, err = normalizedEndpointStrategy(strategy)
	if err != nil {
		return nil, err
	}
	return &endpointSelector{
		endpoints:      endpoints,
		strategy:       strategy,
		attemptTimeout: defaultEndpointAttemptTimeout,
		routingTimeout: defaultEndpointRoutingTimeout,
		cooldown:       defaultEndpointCooldown,
		now:            time.Now,
		coolingUntil:   make([]time.Time, len(endpoints)),
	}, nil
}

func (s *endpointSelector) addrs() []string {
	addrs := make([]string, len(s.endpoints))
	for i, ep := range s.endpoints {
		addrs[i] = ep.addr
	}
	return addrs
}

// beginRoute returns the available endpoints in candidate order. Round-robin
// advances a cursor so each route starts at the next endpoint; failover always
// starts at the highest-priority endpoint and never rotates. available is false
// when every endpoint is cooling down, in which case no network I/O should be
// attempted.
func (s *endpointSelector) beginRoute() (order []int, available bool) {
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()
	order = make([]int, 0, len(s.endpoints))

	if s.strategy == EndpointStrategyFailOver {
		for i := range s.endpoints {
			if now.Before(s.coolingUntil[i]) {
				continue
			}
			order = append(order, i)
		}
		return order, len(order) > 0
	}

	start := int((s.next.Add(1) - 1) % uint64(len(s.endpoints)))
	for i := range s.endpoints {
		idx := (start + i) % len(s.endpoints)
		if now.Before(s.coolingUntil[idx]) {
			continue
		}
		order = append(order, idx)
	}
	return order, len(order) > 0
}

// cool marks an endpoint as unavailable for the cooldown duration.
func (s *endpointSelector) cool(idx int) {
	s.mu.Lock()
	s.coolingUntil[idx] = s.now().Add(s.cooldown)
	s.mu.Unlock()
}

// isRetryableEndpointError reports whether err is an endpoint-local transport
// failure that happened while dialing or before a complete initial handshake
// was received. Cancellation and unknown errors are never treated as
// endpoint failures.
func isRetryableEndpointError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return isSyscallTransportError(err)
}

// endpointConnectError summarizes a routing decision in which no candidate
// could be used. It deliberately does not unwrap to driver.ErrBadConn or
// errBadConnNoWrite, so database/sql does not retry the whole datasource.
type endpointConnectError struct {
	endpoints []string
	errs      []error
}

func newEndpointConnectError(endpoints []string, errs []error) *endpointConnectError {
	return &endpointConnectError{endpoints: endpoints, errs: errs}
}

func (e *endpointConnectError) Error() string {
	if len(e.errs) == 0 {
		return "mysql: all endpoints are cooling down: " + strings.Join(e.endpoints, ", ")
	}
	msgs := make([]string, len(e.errs))
	for i, err := range e.errs {
		msgs[i] = err.Error()
	}
	return "mysql: no usable endpoint among " + strings.Join(e.endpoints, ", ") + ": " + strings.Join(msgs, "; ")
}

// Unwrap lets errors.Is and errors.As inspect the individual failures while
// keeping the aggregate distinguishable from a single endpoint error.
func (e *endpointConnectError) Unwrap() []error {
	return e.errs
}
