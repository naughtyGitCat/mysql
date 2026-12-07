// Go MySQL Driver - A MySQL-Driver for Go's database/sql package
//
// Copyright 2018 The Go-MySQL-Driver Authors. All rights reserved.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at http://mozilla.org/MPL/2.0/.

package mysql

import (
	"context"
	"crypto/tls"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

type connector struct {
	cfg         *Config           // immutable private copy.
	endpoints   *endpointSelector // nil unless Config.Endpoints is configured.
	endpointErr error             // validation error for raw Config values.
}

func encodeConnectionAttributes(cfg *Config) string {
	serverHost, _, _ := net.SplitHostPort(cfg.Addr)
	return encodeConnectionAttributesForHost(cfg, serverHost)
}

func encodeConnectionAttributesForHost(cfg *Config, serverHost string) string {
	connAttrsBuf := make([]byte, 0)

	// default connection attributes
	connAttrsBuf = appendLengthEncodedString(connAttrsBuf, connAttrClientName)
	connAttrsBuf = appendLengthEncodedString(connAttrsBuf, connAttrClientNameValue)
	connAttrsBuf = appendLengthEncodedString(connAttrsBuf, connAttrOS)
	connAttrsBuf = appendLengthEncodedString(connAttrsBuf, connAttrOSValue)
	connAttrsBuf = appendLengthEncodedString(connAttrsBuf, connAttrPlatform)
	connAttrsBuf = appendLengthEncodedString(connAttrsBuf, connAttrPlatformValue)
	connAttrsBuf = appendLengthEncodedString(connAttrsBuf, connAttrPid)
	connAttrsBuf = appendLengthEncodedString(connAttrsBuf, strconv.Itoa(os.Getpid()))
	if serverHost != "" {
		connAttrsBuf = appendLengthEncodedString(connAttrsBuf, connAttrServerHost)
		connAttrsBuf = appendLengthEncodedString(connAttrsBuf, serverHost)
	}

	// user-defined connection attributes
	for connAttr := range strings.SplitSeq(cfg.ConnectionAttributes, ",") {
		k, v, found := strings.Cut(connAttr, ":")
		if !found {
			continue
		}
		connAttrsBuf = appendLengthEncodedString(connAttrsBuf, k)
		connAttrsBuf = appendLengthEncodedString(connAttrsBuf, v)
	}

	return string(connAttrsBuf)
}

func newConnector(cfg *Config) *connector {
	c := &connector{cfg: cfg}
	if cfg.Endpoints != nil {
		c.endpoints, c.endpointErr = newEndpointSelector(cfg.Endpoints, cfg.EndpointStrategy)
	}
	return c
}

// Connect implements driver.Connector interface.
// Connect returns a connection to the database.
func (c *connector) Connect(ctx context.Context) (driver.Conn, error) {
	if c.endpointErr != nil {
		return nil, c.endpointErr
	}

	var err error

	// Invoke beforeConnect if present, with a copy of the configuration
	cfg := c.cfg
	if c.cfg.beforeConnect != nil {
		cfg = c.cfg.Clone()
		err = c.cfg.beforeConnect(ctx, cfg)
		if err != nil {
			return nil, err
		}
		// beforeConnect may have changed the charset, collation, or InterpolateParams.
		if err = cfg.checkUnsafeCharset(); err != nil {
			return nil, err
		}
		// The endpoint candidates are validated and captured when the connector
		// is created. Accepting a changed list here would silently dial the old
		// one, so report the mismatch instead.
		if (cfg.Endpoints != nil) != (c.cfg.Endpoints != nil) || !slices.Equal(cfg.Endpoints, c.cfg.Endpoints) {
			return nil, errors.New("mysql: BeforeConnect cannot change Endpoints; the candidate list is fixed by the connector")
		}
		// The routing strategy is captured with the candidates when the
		// connector is created; accepting a changed value would silently use
		// the old one.
		wantStrategy, err := normalizedEndpointStrategy(c.cfg.EndpointStrategy)
		if err != nil {
			return nil, err
		}
		gotStrategy, err := normalizedEndpointStrategy(cfg.EndpointStrategy)
		if err != nil {
			return nil, err
		}
		if gotStrategy != wantStrategy {
			return nil, errors.New("mysql: BeforeConnect cannot change EndpointStrategy; the strategy is fixed by the connector")
		}
		cfg.encodedAttributes = encodeConnectionAttributes(cfg)
	}

	if cfg.openIDToken != "" && cfg.TLS == nil {
		return nil, ErrOpenIDConnectTLS
	}

	// With Endpoints the configuration must be private to this connection:
	// connection attributes are derived from the endpoint actually selected.
	if c.endpoints != nil {
		cfg = cfg.Clone()
	}

	// Connect to a server and read its Initialization Packet.
	mc, hs, err := c.connectAndReadHandshake(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer mc.finish()

	if c.endpoints != nil {
		// mc.cfg is cfg, so updating it here affects the Handshake Response.
		cfg.encodedAttributes = encodeConnectionAttributesForHost(cfg, hs.host)
	}

	authData := hs.data
	serverCapabilities := hs.serverCapabilities
	serverExtCapabilities := hs.serverExtCapabilities
	plugin := hs.plugin

	if plugin == "" {
		plugin = defaultAuthPlugin
	}

	// TLS verification uses the endpoint that was actually selected unless the
	// user already configured an explicit server name.
	tlsConfig := tlsConfigForEndpoint(cfg, hs.host)

	if tlsConfig != nil && serverCapabilities&clientSSL == 0 && (!cfg.AllowFallbackToPlaintext || cfg.openIDToken != "") {
		mc.cleanup()
		return nil, ErrNoTLS
	}

	if cfg.openIDToken != "" {
		plugin = openIDConnectPlugin
		if serverCapabilities&(clientPluginAuth|clientPluginAuthLenEncClientData) != clientPluginAuth|clientPluginAuthLenEncClientData {
			mc.cleanup()
			return nil, ErrOpenIDConnectCapabilities
		}
	}

	// Establish TLS before starting the authentication plugin, so its context
	// describes the transport that will actually carry its responses.
	mc.initCapabilities(serverCapabilities, serverExtCapabilities)
	tlsEstablished := false
	if mc.capabilities&clientSSL != 0 {
		if err := mc.writeSSLRequestPacket(); err != nil {
			mc.cleanup()
			return nil, err
		}
		tlsConn := tls.Client(mc.netConn, tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			mc.cleanup()
			if cerr := mc.canceled.Value(); cerr != nil {
				return nil, cerr
			}
			return nil, err
		}
		mc.netConn = tlsConn
		tlsEstablished = true
	}

	auth := newAuthContext(mc.cfg, mc.cfg.Passwd, tlsEstablished)
	var authPlugin AuthPlugin
	var authResp []byte
	if cfg.openIDToken != "" {
		authPlugin = &openIDConnectAuthPlugin{token: cfg.openIDToken}
		authResp, err = authPlugin.InitAuth(ctx, authData, auth)
	} else {
		authPlugin, authResp, err = mc.initAuth(ctx, plugin, authData, auth)
		// The greeting names the server's default plugin, not necessarily the
		// connecting account's plugin. If it is unavailable or disabled, advertise
		// our default and let the server select the account's plugin with a switch.
		// Do not hide cancellation or errors from a plugin that actually ran.
		if err != nil && plugin != defaultAuthPlugin && ctx.Err() == nil && authPlugin == nil &&
			(errors.Is(err, ErrUnknownPlugin) || errors.Is(err, ErrOldPassword) || errors.Is(err, ErrCleartextPassword)) {
			mc.cfg.Logger.Print("could not use requested auth plugin '"+plugin+"': ", err.Error())
			plugin = defaultAuthPlugin
			authPlugin, authResp, err = mc.initAuth(ctx, plugin, authData, auth)
		}
	}
	if err != nil {
		mc.cleanup()
		return nil, err
	}

	if err = mc.writeHandshakeResponsePacket(authResp, plugin); err != nil {
		mc.cleanup()
		return nil, err
	}

	// Handle response to auth packet, switch methods if possible
	if err = mc.handleAuthResult(ctx, authData, authPlugin, auth); err != nil {
		// Authentication failed and MySQL has already closed the connection
		// (https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase.html#sect_protocol_connection_phase_fast_path_fails).
		// Do not send COM_QUIT, just cleanup and return the error.
		mc.cleanup()
		return nil, err
	}

	// compression is enabled after auth, not right after sending handshake response.
	if mc.capabilities&(clientCompress|clientZstdCompression) != 0 {
		mc.compress = true
		mc.compIO = newCompIO(mc)
	}
	if mc.cfg.MaxAllowedPacket > 0 {
		mc.maxAllowedPacket = mc.cfg.MaxAllowedPacket
	} else {
		// Get max allowed packet size
		maxap, err := mc.getSystemVar("max_allowed_packet")
		if err != nil {
			mc.Close()
			return nil, err
		}
		n, err := strconv.Atoi(maxap)
		if err != nil {
			mc.Close()
			return nil, fmt.Errorf("invalid max_allowed_packet value (%q): %w", maxap, err)
		}
		mc.maxAllowedPacket = n - 1
	}
	if mc.maxAllowedPacket < maxPacketSize {
		mc.maxWriteSize = mc.maxAllowedPacket
	}

	// Charset: character_set_connection, character_set_client, character_set_results
	if len(mc.cfg.charsets) > 0 {
		for _, cs := range mc.cfg.charsets {
			// ignore errors here - a charset may not exist
			if mc.cfg.Collation != "" {
				err = mc.exec("SET NAMES " + cs + " COLLATE " + mc.cfg.Collation)
			} else {
				err = mc.exec("SET NAMES " + cs)
			}
			if err == nil {
				break
			}
		}
		if err != nil {
			mc.Close()
			return nil, err
		}
	}

	// Handle DSN Params
	err = mc.handleParams()
	if err != nil {
		mc.Close()
		return nil, err
	}

	return mc, nil
}

// handshakeResult is the server greeting read during connection setup.
type handshakeResult struct {
	data                  []byte
	serverCapabilities    capabilityFlag
	serverExtCapabilities extendedCapabilityFlag
	plugin                string
	host                  string // selected endpoint host, empty for a single addr
}

func newMySQLConn(cfg *Config) *mysqlConn {
	mc := &mysqlConn{
		maxAllowedPacket: maxPacketSize,
		maxWriteSize:     maxPacketSize - 1,
		closech:          make(chan struct{}),
		cfg:              cfg,
	}
	mc.parseTime = cfg.ParseTime
	return mc
}

// dial opens the network connection for addr and records the raw connection.
func (mc *mysqlConn) dial(ctx context.Context, cfg *Config, addr string) error {
	var err error
	if cfg.DialFunc != nil {
		mc.netConn, err = cfg.DialFunc(ctx, cfg.Net, addr)
	} else {
		dialsLock.RLock()
		dial, ok := dials[cfg.Net]
		dialsLock.RUnlock()
		if ok {
			mc.netConn, err = dial(ctx, addr)
		} else {
			nd := net.Dialer{}
			mc.netConn, err = nd.DialContext(ctx, cfg.Net, addr)
		}
	}
	if err != nil {
		return err
	}
	mc.rawConn = mc.netConn

	// Enable TCP Keepalives on TCP connections
	if tc, ok := mc.netConn.(*net.TCPConn); ok {
		if err := tc.SetKeepAlive(true); err != nil {
			mc.cfg.Logger.Print(err)
		}
	}
	return nil
}

// connectAndReadHandshake dials the configured server (or one of the configured
// endpoints) and reads the initial handshake. The caller owns mc when nil error
// is returned and must call mc.finish when done.
func (c *connector) connectAndReadHandshake(ctx context.Context, cfg *Config) (*mysqlConn, handshakeResult, error) {
	if c.endpoints == nil {
		mc := newMySQLConn(cfg)

		dctx := ctx
		if cfg.Timeout > 0 {
			var cancel context.CancelFunc
			dctx, cancel = context.WithTimeout(ctx, cfg.Timeout)
			defer cancel()
		}
		if err := mc.dial(dctx, cfg, cfg.Addr); err != nil {
			return nil, handshakeResult{}, err
		}

		// Call startWatcher for context support (From Go 1.8)
		mc.startWatcher()
		if err := mc.watchCancel(ctx); err != nil {
			mc.cleanup()
			return nil, handshakeResult{}, err
		}
		mc.buf = newBuffer()

		data, serverCapabilities, serverExtCapabilities, plugin, err := mc.readHandshakePacket()
		if err != nil {
			mc.cleanup()
			return nil, handshakeResult{}, err
		}
		return mc, handshakeResult{
			data:                  data,
			serverCapabilities:    serverCapabilities,
			serverExtCapabilities: serverExtCapabilities,
			plugin:                plugin,
		}, nil
	}

	return c.connectToEndpoints(ctx, cfg)
}

// connectToEndpoints tries the configured endpoints once each in the order
// selected by the configured EndpointStrategy, failing over only for transport
// errors before a handshake arrives.
func (c *connector) connectToEndpoints(ctx context.Context, cfg *Config) (*mysqlConn, handshakeResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, handshakeResult{}, err
	}

	sel := c.endpoints
	order, available := sel.beginRoute()
	if !available {
		return nil, handshakeResult{}, newEndpointConnectError(sel.addrs(), nil)
	}

	routingCtx, cancelRouting := context.WithTimeout(ctx, sel.routingTimeout)
	defer cancelRouting()

	var (
		failures        []error
		budgetExhausted bool
	)
	for _, idx := range order {
		if err := ctx.Err(); err != nil {
			return nil, handshakeResult{}, err
		}
		if routingCtx.Err() != nil {
			budgetExhausted = true
			break
		}

		ep := sel.endpoints[idx]
		attemptCtx, cancelAttempt := context.WithTimeout(routingCtx, sel.attemptTimeout)
		dialCtx := attemptCtx
		cancelDial := func() {}
		if cfg.Timeout > 0 {
			var cancel context.CancelFunc
			dialCtx, cancel = context.WithTimeout(attemptCtx, cfg.Timeout)
			cancelDial = cancel
		}

		mc := newMySQLConn(cfg)
		err := mc.dial(dialCtx, cfg, ep.addr)
		cancelDial()
		if err != nil {
			cancelAttempt()
			if cerr := ctx.Err(); cerr != nil {
				return nil, handshakeResult{}, cerr
			}
			if routingCtx.Err() != nil {
				budgetExhausted = true
				break
			}
			// A context deadline from the per-candidate or cfg.Timeout cap is a
			// dial timeout. Parent cancellation was handled above.
			if !isRetryableEndpointError(err) && !errors.Is(err, context.DeadlineExceeded) {
				return nil, handshakeResult{}, wrapEndpointError(ep.addr, err)
			}
			sel.cool(idx)
			failures = append(failures, wrapEndpointError(ep.addr, err))
			continue
		}

		// Call startWatcher for context support (From Go 1.8)
		mc.startWatcher()
		if err := mc.watchCancel(ctx); err != nil {
			mc.cleanup()
			cancelAttempt()
			if cerr := ctx.Err(); cerr != nil {
				return nil, handshakeResult{}, cerr
			}
			return nil, handshakeResult{}, err
		}
		mc.buf = newBuffer()

		// The routing limits cover dialing and waiting for the greeting. Use
		// the attempt deadline as a ceiling on each greeting read so ReadTimeout
		// can only make it tighter.
		if deadline, ok := attemptCtx.Deadline(); ok {
			mc.routingDeadline = deadline
		}
		mc.readBytes = 0

		data, serverCapabilities, serverExtCapabilities, plugin, handshakeErr := mc.readHandshakePacket()
		mc.routingDeadline = time.Time{}
		if handshakeErr == nil {
			// Authentication and initialization are no longer covered by the
			// routing budgets, so drop any routing read deadline.
			if err := mc.netConn.SetReadDeadline(time.Time{}); err != nil {
				mc.cleanup()
				cancelAttempt()
				// The watcher may have closed the connection because the caller
				// was canceled while the deadline was being cleared. Report the
				// cancellation rather than the resulting net error.
				if cerr := ctx.Err(); cerr != nil {
					return nil, handshakeResult{}, cerr
				}
				if cerr := mc.canceled.Value(); cerr != nil {
					return nil, handshakeResult{}, cerr
				}
				return nil, handshakeResult{}, err
			}
			cancelAttempt()
			return mc, handshakeResult{
				data:                  data,
				serverCapabilities:    serverCapabilities,
				serverExtCapabilities: serverExtCapabilities,
				plugin:                plugin,
				host:                  ep.host,
			}, nil
		}

		bytesRead := mc.readBytes
		readErr := mc.readErr
		mc.cleanup()
		cancelAttempt()

		if cerr := ctx.Err(); cerr != nil {
			return nil, handshakeResult{}, cerr
		}
		if routingCtx.Err() != nil {
			budgetExhausted = true
			break
		}
		// Fail over only if nothing (not even a partial greeting) was received
		// and the failure is a retryable transport error. A server rejection or
		// a malformed greeting must not switch to another endpoint.
		if bytesRead == 0 && isRetryableEndpointError(readErr) {
			sel.cool(idx)
			failures = append(failures, wrapEndpointError(ep.addr, endpointAttemptError(handshakeErr, readErr)))
			continue
		}
		return nil, handshakeResult{}, wrapEndpointError(ep.addr, endpointAttemptError(handshakeErr, readErr))
	}

	if budgetExhausted && len(failures) == 0 {
		failures = append(failures, fmt.Errorf("mysql: routing timeout after %s", sel.routingTimeout))
	}
	return nil, handshakeResult{}, newEndpointConnectError(sel.addrs(), failures)
}

// endpointAttemptError keeps the transport error that ended an attempt before a
// greeting was complete. readPacket replaces read failures with ErrInvalidConn,
// which hides causes such as timeouts, so retain both: the read cause for the
// caller and the protocol error for existing sentinel checks.
func endpointAttemptError(handshakeErr, readErr error) error {
	switch {
	case readErr == nil || readErr == handshakeErr:
		return handshakeErr
	case handshakeErr == nil:
		return readErr
	default:
		return errors.Join(handshakeErr, readErr)
	}
}

// wrapEndpointError adds the endpoint address without allowing a sentinel that
// database/sql treats as a whole-connection retry to escape from a more complex
// multi-endpoint result.
func wrapEndpointError(addr string, err error) error {
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, errBadConnNoWrite) {
		return fmt.Errorf("mysql: endpoint %s: %v", addr, err)
	}
	return fmt.Errorf("mysql: endpoint %s: %w", addr, err)
}

// Driver implements driver.Connector interface.
// Driver returns &MySQLDriver{}.
func (c *connector) Driver() driver.Driver {
	return &MySQLDriver{}
}
