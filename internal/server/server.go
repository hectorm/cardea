package server

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/fsnotify/fsnotify"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/hectorm/cardea/pkg/authkeys"
	"github.com/hectorm/cardea/pkg/totp"

	"github.com/hectorm/cardea/internal/config"
	"github.com/hectorm/cardea/internal/credential"
	"github.com/hectorm/cardea/internal/metrics"
	"github.com/hectorm/cardea/internal/ratelimit"
	"github.com/hectorm/cardea/internal/recorder"
	"github.com/hectorm/cardea/internal/tpm"
	"github.com/hectorm/cardea/internal/utils/ansi"
	"github.com/hectorm/cardea/internal/utils/bytesize"
	"github.com/hectorm/cardea/internal/utils/disk"
)

const (
	frontendLoginTimeout  = 120 * time.Second
	backendConnectTimeout = 10 * time.Second
	sftpCommand           = "internal-sftp"
)

var (
	nodeIDRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$`)
	bufferPool  = sync.Pool{
		New: func() any {
			return make([]byte, 32*1024)
		},
	}
)

type Server struct {
	config               *config.Config
	sshServerConfig      *ssh.ServerConfig
	sshClientConfig      *ssh.ClientConfig
	credentialProvider   credential.Provider
	signers              []ssh.Signer
	totp                 *totpVerifier
	authKeysDB           authKeysDB
	authKeysMu           sync.RWMutex
	hostKeysDB           *hostKeysDB
	hostKeysMu           sync.RWMutex
	banner               string
	bannerMu             sync.RWMutex
	listener             net.Listener
	connMap              sync.Map
	connNum              atomic.Int64
	rateLimit            *ratelimit.RateLimit
	recordingsMaxPercent float64
	recordingsMaxBytes   int64
	metrics              *metrics.Metrics
	ctx                  context.Context
	cancel               context.CancelFunc
	done                 chan struct{}
	wg                   sync.WaitGroup
}

type authDenyReason string

const (
	authDenyReasonUnknownKey       authDenyReason = "unknown_key"
	authDenyReasonInvalidBackend   authDenyReason = "invalid_backend"
	authDenyReasonDeniedBackend    authDenyReason = "denied_backend"
	authDenyReasonDeniedStartTime  authDenyReason = "denied_start_time"
	authDenyReasonDeniedExpiryTime authDenyReason = "denied_expiry_time"
	authDenyReasonDeniedTimeWindow authDenyReason = "denied_time_window"
	authDenyReasonDeniedSource     authDenyReason = "denied_source"
	authDenyReasonDeniedTOTP       authDenyReason = "denied_totp"
)

type authDecision struct {
	pubKeyOpts    *authkeys.AuthorizedKeyOptions
	pubKeyComment string
	denyReason    authDenyReason
}

func (d authDecision) allowed() bool {
	return d.pubKeyOpts != nil
}

type authRequest struct {
	user              string
	remoteAddr        net.Addr
	sessionID         string
	pubKey            string
	pubKeyFingerprint string
}

type authConnection struct {
	authRequest
	pubKeyOpts    *authkeys.AuthorizedKeyOptions
	pubKeyComment string
}

type authConnectionKey struct{}

type Option func(*Server) error

func NewServer(cfg *config.Config, opts ...Option) (_ *Server, err error) {
	cfgCopy := *cfg
	srv := &Server{
		config:  &cfgCopy,
		metrics: metrics.NewMetrics(),
		done:    make(chan struct{}),
	}

	for _, opt := range opts {
		if err := opt(srv); err != nil {
			return nil, err
		}
	}

	srv.config.NodeID = os.ExpandEnv(srv.config.NodeID)
	if srv.config.NodeID != "" && !nodeIDRegex.MatchString(srv.config.NodeID) {
		return nil, fmt.Errorf("invalid node-id %q: must start with [A-Za-z0-9], contain only [A-Za-z0-9._-], max 253 chars", srv.config.NodeID)
	}
	srv.metrics.NodeID = srv.config.NodeID

	if srv.credentialProvider == nil {
		switch srv.config.KeyStrategy {
		case "file":
			passphrase, err := config.ResolveSecret(srv.config.PrivateKeyPassphrase, srv.config.PrivateKeyPassphraseFile, "passphrase")
			if err != nil {
				return nil, err
			}
			provider, err := credential.NewFileKeyProvider(srv.config.PrivateKeyFile, passphrase)
			if err != nil {
				return nil, fmt.Errorf("file key: %w", err)
			}
			srv.credentialProvider = provider
		case "tpm":
			parentHandle, err := tpm.ParseParentHandle(srv.config.TPMParentHandle)
			if err != nil {
				return nil, err
			}

			parentAuth, err := config.ResolveSecret(srv.config.TPMParentAuth, srv.config.TPMParentAuthFile, "parent auth")
			if err != nil {
				return nil, err
			}

			keyAuth, err := config.ResolveSecret(srv.config.TPMKeyAuth, srv.config.TPMKeyAuthFile, "key auth")
			if err != nil {
				return nil, err
			}

			provider, err := credential.NewTPMKeyProvider(
				srv.config.TPMDevice,
				srv.config.TPMKeyFile,
				&tpm.KeyOptions{
					ParentHandle: parentHandle,
					ParentAuth:   []byte(parentAuth),
					KeyAuth:      []byte(keyAuth),
				},
			)
			if err != nil {
				return nil, fmt.Errorf("tpm key: %w", err)
			}
			srv.credentialProvider = provider
		default:
			return nil, fmt.Errorf("invalid key-strategy %q", srv.config.KeyStrategy)
		}
		srv.signers = srv.credentialProvider.Signers()
		defer func() {
			if err != nil {
				_ = srv.credentialProvider.Close()
			}
		}()
	}

	if srv.config.TOTPKey != "" || srv.config.TOTPKeyFile != "" {
		secret, err := config.ResolveSecret(srv.config.TOTPKey, srv.config.TOTPKeyFile, "TOTP key")
		if err != nil {
			return nil, err
		}
		key, err := totp.ParseKey(secret)
		if err != nil {
			return nil, fmt.Errorf("totp key: %w", err)
		}
		srv.totp = newTOTPVerifier(key)
	}

	if srv.authKeysDB == nil {
		authKeysDB, err := srv.newAuthorizedKeysDB(srv.config.AuthorizedKeysFile)
		if err != nil {
			return nil, err
		}
		srv.authKeysDB = authKeysDB
	}

	if srv.hostKeysDB == nil {
		hostKeysDB, err := srv.newHostKeysDB(srv.config.KnownHostsFile)
		if err != nil {
			return nil, err
		}
		srv.hostKeysDB = hostKeysDB
	}

	debug.FreeOSMemory()

	if srv.config.BannerFile != "" {
		banner, err := srv.loadBanner(srv.config.BannerFile)
		if err != nil {
			return nil, err
		}
		srv.banner = banner
	}

	if srv.rateLimit == nil && srv.config.RateLimitMax > 0 {
		srv.rateLimit = ratelimit.NewRateLimit(100000, srv.config.RateLimitMax, srv.config.RateLimitTime)
	}

	maxPercent, maxBytes, err := bytesize.Parse(srv.config.RecordingsMaxDiskUsage)
	if err != nil {
		return nil, err
	}
	srv.recordingsMaxPercent = maxPercent
	srv.recordingsMaxBytes = maxBytes

	serverAlgos := ssh.SupportedAlgorithms()
	srv.sshServerConfig = &ssh.ServerConfig{
		KeyExchanges: slices.DeleteFunc(serverAlgos.KeyExchanges, func(algo string) bool {
			return strings.HasPrefix(algo, "diffie-hellman-")
		}),
		Ciphers:                   serverAlgos.Ciphers,
		MACs:                      serverAlgos.MACs,
		PublicKeyAuthAlgorithms:   serverAlgos.PublicKeyAuths,
		ServerVersion:             "SSH-2.0-Cardea",
		PublicKeyCallback:         srv.publicKeyCallback,
		VerifiedPublicKeyCallback: srv.verifiedPublicKeyCallback,
		BannerCallback:            srv.bannerCallback,
		MaxAuthTries:              6,
	}
	// The first key of each type wins
	for _, signer := range slices.Backward(srv.signers) {
		srv.sshServerConfig.AddHostKey(signer)
	}

	clientAlgos := ssh.SupportedAlgorithms()
	srv.sshClientConfig = &ssh.ClientConfig{
		KeyExchanges:    clientAlgos.KeyExchanges,
		Ciphers:         clientAlgos.Ciphers,
		MACs:            clientAlgos.MACs,
		HostKeyCallback: srv.hostKeyCallback,
	}

	// #nosec G118 - Cancel is called in Server.Stop()
	srv.ctx, srv.cancel = context.WithCancel(context.Background())

	return srv, nil
}

func WithCredentialProvider(provider credential.Provider) Option {
	return func(srv *Server) error {
		srv.credentialProvider = provider
		srv.signers = provider.Signers()
		return nil
	}
}

func WithAuthorizedKeysDB(authKeysDB authKeysDB) Option {
	return func(srv *Server) error {
		srv.authKeysDB = authKeysDB
		return nil
	}
}

func WithHostKeysDB(hostKeysDB *hostKeysDB) Option {
	return func(srv *Server) error {
		srv.hostKeysDB = hostKeysDB
		return nil
	}
}

func WithRateLimit(rateLimit *ratelimit.RateLimit) Option {
	return func(srv *Server) error {
		srv.rateLimit = rateLimit
		return nil
	}
}

func (srv *Server) Start() error {
	slog.Info("starting SSH server")

	var err error
	if srv.listener, err = net.Listen("tcp", srv.config.Listen); err != nil {
		return err
	}

	slog.Info("SSH server listening",
		"node_id", srv.config.NodeID,
		"address", srv.Address(),
	)
	for _, signer := range srv.signers {
		slog.Info("host key",
			"fingerprint", ssh.FingerprintSHA256(signer.PublicKey()),
			"public_key", srv.marshalAuthorizedKey(signer.PublicKey()),
		)
	}

	srv.fileWatcher()
	srv.diskCleanupWorker()
	srv.revalidateActiveConnectionsWorker()

	go func() {
		for {
			select {
			case <-srv.ctx.Done():
				return
			default:
			}

			conn, err := srv.listener.Accept()
			if err != nil {
				select {
				case <-srv.ctx.Done():
					return
				case <-time.After(1 * time.Second):
					slog.Error("failed to accept incoming connection", "error", err)
					continue
				}
			}

			srv.wg.Go(func() {
				if err := srv.handleConnection(conn); err != nil {
					slog.Error("connection error", "remote_addr", conn.RemoteAddr(), "error", err)
				}
			})
		}
	}()

	return nil
}

func (srv *Server) Stop() error {
	slog.Info("stopping SSH server")

	srv.cancel()

	if srv.listener != nil {
		if err := srv.listener.Close(); err != nil {
			return err
		}
	}

	srv.connMap.Range(func(key, value any) bool {
		if conn, ok := key.(net.Conn); ok {
			_ = conn.Close()
			srv.connMap.Delete(conn)
		}
		return true
	})

	done := make(chan struct{}, 1)
	go func() {
		srv.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		slog.Info("all connection handlers finished")
	case <-time.After(10 * time.Second):
		slog.Warn("shutdown timeout, some connection handlers are still running")
	}

	if srv.credentialProvider != nil {
		if err := srv.credentialProvider.Close(); err != nil {
			slog.Warn("failed to close credential provider", "error", err)
		}
	}

	close(srv.done)
	return nil
}

func (srv *Server) Address() *net.TCPAddr {
	if srv.listener != nil {
		addr := srv.listener.Addr()
		if addr, ok := addr.(*net.TCPAddr); ok {
			return addr
		}
	}
	return &net.TCPAddr{}
}

func (srv *Server) Config() config.Config {
	return *srv.config
}

func (srv *Server) Metrics() *metrics.Metrics {
	return srv.metrics
}

func (srv *Server) Done() <-chan struct{} {
	return srv.done
}

func (srv *Server) handleConnection(tcpConn net.Conn) error {
	srv.connMap.Store(tcpConn, struct{}{})
	defer func() {
		if _, loaded := srv.connMap.LoadAndDelete(tcpConn); loaded {
			_ = tcpConn.Close()
		}
	}()

	connNum := srv.connNum.Add(1)
	srv.metrics.ConnectionsActive.Add(1)
	srv.metrics.ConnectionsTotal.Add(1)
	defer func() {
		srv.connNum.Add(-1)
		srv.metrics.ConnectionsActive.Add(-1)
	}()
	if srv.config.ConnectionsMax > 0 && connNum > int64(srv.config.ConnectionsMax) {
		srv.metrics.ConnectionRejectionsTotal.Add(1)
		return fmt.Errorf("max connections reached")
	}

	ip, _, err := net.SplitHostPort(tcpConn.RemoteAddr().String())
	if err != nil {
		return err
	}

	if srv.rateLimit != nil && !srv.rateLimit.Take(ip) {
		srv.metrics.RateLimitRejectionsTotal.Add(1)
		return fmt.Errorf("rate limit exceeded for %s", ip)
	}

	frontendConn, channels, requests, err := srv.newFrontendConnection(tcpConn)
	if err != nil {
		if _, ok := err.(*ssh.ServerAuthError); ok {
			return nil
		}
		return err
	} else if srv.rateLimit != nil {
		srv.rateLimit.Reset(ip)
	}
	defer func() { _ = frontendConn.Close() }()

	if frontendConn.Permissions == nil {
		return fmt.Errorf("authorization data not provided")
	}
	authConn, ok := frontendConn.Permissions.ExtraData[authConnectionKey{}].(*authConnection)
	if !ok {
		return fmt.Errorf("authorization data not provided")
	}
	if authConn.pubKeyOpts == nil {
		return fmt.Errorf("authorized key options not provided")
	}

	srv.connMap.Store(tcpConn, authConn)

	permitconnect, err := authkeys.ParsePermitConnect(authConn.user)
	if err != nil {
		return err
	}

	backendConn, err := srv.newBackendConnection(permitconnect)
	if err != nil {
		return err
	}
	defer func() { _ = backendConn.Close() }()

	if slog.Default().Enabled(srv.ctx, slog.LevelDebug) {
		frontend := frontendConn.Conn.(ssh.AlgorithmsConnMetadata).Algorithms()
		backend := backendConn.Conn.(ssh.AlgorithmsConnMetadata).Algorithms()
		slog.Debug("negotiated SSH algorithms",
			"backend", authConn.user,
			"session_id", authConn.sessionID,
			"frontend_kex", frontend.KeyExchange,
			"frontend_host_key_algorithm", frontend.HostKey,
			"frontend_read_cipher", frontend.Read.Cipher,
			"frontend_read_mac", frontend.Read.MAC,
			"frontend_write_cipher", frontend.Write.Cipher,
			"frontend_write_mac", frontend.Write.MAC,
			"backend_kex", backend.KeyExchange,
			"backend_host_key_algorithm", backend.HostKey,
			"backend_read_cipher", backend.Read.Cipher,
			"backend_read_mac", backend.Read.MAC,
			"backend_write_cipher", backend.Write.Cipher,
			"backend_write_mac", backend.Write.MAC,
		)
	}

	var sessionCount, forwardCount atomic.Int64
	var sessionSeqCount atomic.Uint64

	if err := srv.announceHostKeys(frontendConn); err != nil {
		slog.Debug("failed to announce host keys", "error", err)
	}

	// Handle global requests
	go func() {
		hostKeyProofs := len(srv.signers)
		for req := range requests {
			switch req.Type {
			case hostKeysProveRequest:
				reply, err := srv.proveHostKeys(frontendConn, req.Payload, &hostKeyProofs)
				if err != nil {
					slog.Debug("host keys not proven", "error", err)
				}
				if req.WantReply {
					_ = req.Reply(err == nil, reply)
				}
			case "tcpip-forward", "cancel-tcpip-forward":
				if err := srv.handleTCPIPForward(backendConn, authConn.pubKeyOpts, req); err != nil {
					slog.Error("tcpip-forward error", "error", err)
				}
			case "streamlocal-forward@openssh.com", "cancel-streamlocal-forward@openssh.com":
				if err := srv.handleStreamLocalForward(backendConn, authConn.pubKeyOpts, req); err != nil {
					slog.Error("streamlocal-forward error", "error", err)
				}
			case "keepalive@openssh.com":
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			default:
				slog.Debug("unsupported global request type", "type", req.Type)
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}
	}()

	// Handle frontend channels
	go func() {
		for newChannel := range channels {
			switch newChannel.ChannelType() {
			case "session":
				if n := sessionCount.Add(1); srv.config.SessionsMax > 0 && n > int64(srv.config.SessionsMax) {
					sessionCount.Add(-1)
					srv.metrics.SessionRejectionsTotal.Add(1)
					slog.Debug("rejecting session channel, per-connection limit reached", "limit", srv.config.SessionsMax)
					_ = newChannel.Reject(ssh.ResourceShortage, "too many concurrent sessions")
					continue
				}
				sessionSeq := sessionSeqCount.Add(1)
				go func() {
					defer sessionCount.Add(-1)
					if err := srv.handleSession(frontendConn, backendConn, authConn, newChannel, sessionSeq); err != nil {
						slog.Error("session error", "error", err)
					}
				}()
			case "direct-tcpip":
				if n := forwardCount.Add(1); srv.config.ForwardsMax > 0 && n > int64(srv.config.ForwardsMax) {
					forwardCount.Add(-1)
					srv.metrics.ForwardRejectionsTotal.Add(1)
					slog.Debug("rejecting direct-tcpip channel, per-connection limit reached", "limit", srv.config.ForwardsMax)
					_ = newChannel.Reject(ssh.ResourceShortage, "too many concurrent forwards")
					continue
				}
				go func() {
					defer forwardCount.Add(-1)
					if err := srv.handleDirectTCPIP(backendConn, authConn.pubKeyOpts, newChannel); err != nil {
						slog.Error("direct-tcpip error", "error", err)
					}
				}()
			case "direct-streamlocal@openssh.com":
				if n := forwardCount.Add(1); srv.config.ForwardsMax > 0 && n > int64(srv.config.ForwardsMax) {
					forwardCount.Add(-1)
					srv.metrics.ForwardRejectionsTotal.Add(1)
					slog.Debug("rejecting direct-streamlocal channel, per-connection limit reached", "limit", srv.config.ForwardsMax)
					_ = newChannel.Reject(ssh.ResourceShortage, "too many concurrent forwards")
					continue
				}
				go func() {
					defer forwardCount.Add(-1)
					if err := srv.handleDirectStreamLocal(backendConn, authConn.pubKeyOpts, newChannel); err != nil {
						slog.Error("direct-streamlocal error", "error", err)
					}
				}()
			default:
				slog.Warn("unsupported channel type", "type", newChannel.ChannelType())
				_ = newChannel.Reject(ssh.UnknownChannelType, "unsupported channel type")
			}
		}
	}()

	// Handle backend channels
	go func() {
		forwardedTCPIP := backendConn.HandleChannelOpen("forwarded-tcpip")
		forwardedStreamLocal := backendConn.HandleChannelOpen("forwarded-streamlocal@openssh.com")
		for forwardedTCPIP != nil || forwardedStreamLocal != nil {
			select {
			case newChannel, ok := <-forwardedTCPIP:
				if !ok {
					forwardedTCPIP = nil
					continue
				}
				if n := forwardCount.Add(1); srv.config.ForwardsMax > 0 && n > int64(srv.config.ForwardsMax) {
					forwardCount.Add(-1)
					srv.metrics.ForwardRejectionsTotal.Add(1)
					slog.Debug("rejecting forwarded-tcpip channel, per-connection limit reached", "limit", srv.config.ForwardsMax)
					_ = newChannel.Reject(ssh.ResourceShortage, "too many concurrent forwards")
					continue
				}
				go func() {
					defer forwardCount.Add(-1)
					if err := srv.handleForwardedTCPIP(frontendConn, authConn.pubKeyOpts, newChannel); err != nil {
						slog.Error("forwarded-tcpip error", "error", err)
					}
				}()
			case newChannel, ok := <-forwardedStreamLocal:
				if !ok {
					forwardedStreamLocal = nil
					continue
				}
				if n := forwardCount.Add(1); srv.config.ForwardsMax > 0 && n > int64(srv.config.ForwardsMax) {
					forwardCount.Add(-1)
					srv.metrics.ForwardRejectionsTotal.Add(1)
					slog.Debug("rejecting forwarded-streamlocal channel, per-connection limit reached", "limit", srv.config.ForwardsMax)
					_ = newChannel.Reject(ssh.ResourceShortage, "too many concurrent forwards")
					continue
				}
				go func() {
					defer forwardCount.Add(-1)
					if err := srv.handleForwardedStreamLocal(frontendConn, authConn.pubKeyOpts, newChannel); err != nil {
						slog.Error("forwarded-streamlocal error", "error", err)
					}
				}()
			}
		}
	}()

	_ = frontendConn.Wait()

	return nil
}

func (srv *Server) handleSession(
	frontendConn *ssh.ServerConn, backendConn *ssh.Client,
	authConn *authConnection, newChannel ssh.NewChannel, sessionSeq uint64,
) error {
	backendChannel, backendRequests, err := backendConn.OpenChannel("session", nil)
	if err != nil {
		_ = newChannel.Reject(ssh.ConnectionFailed, "internal error")
		return err
	}
	defer func() { _ = backendChannel.Close() }()

	exited := make(chan *ssh.Request, 1)
	go func() {
		defer close(exited)
		for req := range backendRequests {
			if req.Type == "exit-status" || req.Type == "exit-signal" {
				select {
				case exited <- req:
				default:
				}
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}()

	frontendChannel, requests, err := newChannel.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = frontendChannel.Close() }()

	srv.metrics.SessionsTotal.Add(1)
	srv.metrics.SessionsActive.Add(1)
	defer srv.metrics.SessionsActive.Add(-1)

	var asciicastRec *recorder.AsciicastV3Recorder
	var asciicastHeader *recorder.AsciicastV3Header
	if srv.config.RecordingsDir != "" && !authConn.pubKeyOpts.NoRecording {
		now := time.Now().UTC()
		nodeSuffix := ""
		if srv.config.NodeID != "" {
			nodeSuffix = "-" + srv.config.NodeID
		}
		path := filepath.Join(
			filepath.Join(srv.config.RecordingsDir, now.Format("2006"), now.Format("01"), now.Format("02")),
			fmt.Sprintf("%s-%s_%d%s.cast.gz", now.Format("150405"), authConn.sessionID, sessionSeq, nodeSuffix),
		)
		asciicastRec = recorder.NewAsciicastV3Recorder(path)
		asciicastHeader = recorder.NewAsciicastV3Header(fmt.Sprintf(
			"Connection to %q from %q",
			backendConn.RemoteAddr(),
			frontendConn.RemoteAddr(),
		))
		asciicastHeader.Cardea = &recorder.AsciicastV3Cardea{
			NodeID:        srv.config.NodeID,
			BackendTarget: frontendConn.User(),
			BackendAddr:   backendConn.RemoteAddr().String(),
			FrontendAddr:  frontendConn.RemoteAddr().String(),
			SessionID:     authConn.sessionID,
			SessionSeq:    sessionSeq,
			Fingerprint:   authConn.pubKeyFingerprint,
			Comment:       authConn.pubKeyComment,
		}
		defer func() { _ = asciicastRec.Close() }()
	}

	for _, env := range authConn.pubKeyOpts.Environments {
		if env.Sign == "" {
			if err := srv.sendRequest(backendChannel, "env", ssh.Marshal(struct{ Name, Value string }{env.Name, env.Value})); err != nil {
				slog.Debug("failed to set environment variable from authorized key", "name", env.Name, "error", err)
			}
		}
	}

	forwardInput := func() {
		defer func() { _ = backendChannel.CloseWrite() }()
		buf := bufferPool.Get()
		defer bufferPool.Put(buf)
		_, _ = io.CopyBuffer(backendChannel, frontendChannel, buf.([]byte))
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		buf := bufferPool.Get()
		defer bufferPool.Put(buf)
		var writers io.Writer = frontendChannel
		if asciicastRec != nil {
			writers = io.MultiWriter(writers, asciicastRec)
		}
		_, _ = io.CopyBuffer(writers, backendChannel, buf.([]byte))
	}()
	go func() {
		defer wg.Done()
		buf := bufferPool.Get()
		defer bufferPool.Put(buf)
		var writers io.Writer = frontendChannel.Stderr()
		if asciicastRec != nil {
			writers = io.MultiWriter(writers, asciicastRec)
		}
		_, _ = io.CopyBuffer(writers, backendChannel.Stderr(), buf.([]byte))
	}()

	go func() {
		if err := srv.handleRequests(backendChannel, authConn.pubKeyOpts, requests, forwardInput, asciicastRec, asciicastHeader); err != nil {
			slog.Error("failed to handle request", "error", err)
		}
		_ = backendChannel.Close()
	}()

	wg.Wait()

	exitStatus := uint32(255)
	if exitReq := <-exited; exitReq != nil {
		_, _ = frontendChannel.SendRequest(exitReq.Type, false, exitReq.Payload)
		var payload struct{ ExitStatus uint32 }
		if exitReq.Type == "exit-status" && ssh.Unmarshal(exitReq.Payload, &payload) == nil {
			exitStatus = payload.ExitStatus
		}
	}

	if asciicastRec != nil {
		if _, err := asciicastRec.Write([]byte("\x1bc")); err != nil {
			slog.Error("failed to write reset event", "error", err)
		}
		if err := asciicastRec.WriteExit(exitStatus); err != nil {
			slog.Error("failed to write exit event", "error", err)
		}
	}

	return nil
}

func (srv *Server) handleRequests(
	backendChannel ssh.Channel, authKeyOpts *authkeys.AuthorizedKeyOptions, requests <-chan *ssh.Request, forwardInput func(),
	asciicastRec *recorder.AsciicastV3Recorder, asciicastHeader *recorder.AsciicastV3Header,
) error {
	ptyRequested := false
	commandStarted := false
	for req := range requests {
		ok := false
		switch req.Type {
		case "pty-req":
			if authKeyOpts.NoPty {
				break
			}
			var payload struct {
				Term     string
				Columns  uint32
				Rows     uint32
				Width    uint32
				Height   uint32
				Modelist string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				slog.Error("failed to parse pty-req payload", "error", err)
				break
			}
			if asciicastHeader != nil {
				asciicastHeader.Term.Cols = payload.Columns
				asciicastHeader.Term.Rows = payload.Rows
				asciicastHeader.Term.Type = payload.Term
				asciicastHeader.Env["TERM"] = payload.Term
			}
			if err := srv.sendRequest(backendChannel, req.Type, req.Payload); err != nil {
				slog.Error("failed to request pty", "error", err)
				break
			}
			ptyRequested = true
			ok = true
		case "window-change":
			var payload struct {
				Columns uint32
				Rows    uint32
				Width   uint32
				Height  uint32
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				slog.Error("failed to parse window-change payload", "error", err)
				break
			}
			if asciicastRec != nil && asciicastHeader != nil {
				asciicastHeader.Term.Cols = payload.Columns
				asciicastHeader.Term.Rows = payload.Rows
				if err := asciicastRec.WriteResize(payload.Columns, payload.Rows); err != nil {
					slog.Error("failed to write resize event", "error", err)
					break
				}
			}
			if _, err := backendChannel.SendRequest(req.Type, false, req.Payload); err != nil {
				slog.Error("failed to send window-change", "error", err)
				break
			}
			ok = true
		case "env":
			var payload struct {
				Name  string
				Value string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				slog.Error("failed to parse env payload", "error", err)
				break
			}
			if !srv.isClientEnvAllowed(authKeyOpts, payload.Name) {
				slog.Debug("ignoring client env request", "name", payload.Name)
				ok = true
				break
			}
			if asciicastHeader != nil {
				asciicastHeader.Env[payload.Name] = payload.Value
			}
			if err := srv.sendRequest(backendChannel, req.Type, req.Payload); err != nil {
				slog.Error("failed to set env", "error", err)
				break
			}
			ok = true
		case "exec":
			if authKeyOpts.Command == sftpCommand {
				slog.Warn("exec request ignored, command option is set", "command", authKeyOpts.Command)
				break
			}
			var payload struct {
				Command string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				slog.Error("failed to parse exec payload", "error", err)
				break
			}
			envPayload := ssh.Marshal(struct{ Name, Value string }{"SSH_ORIGINAL_COMMAND", payload.Command})
			command := authKeyOpts.Command
			if command == "" {
				command = payload.Command
			} else if err := srv.sendRequest(backendChannel, "env", envPayload); err != nil {
				slog.Warn("failed to set SSH_ORIGINAL_COMMAND", "error", err)
			}
			if asciicastRec != nil && asciicastHeader != nil {
				asciicastHeader.Command = command
				if err := asciicastRec.WriteHeader(asciicastHeader); err != nil {
					slog.Error("failed to write header", "error", err)
					break
				}
				if !ptyRequested {
					if err := asciicastRec.Pause(command); err != nil {
						slog.Error("failed to pause recording", "error", err)
						break
					}
				}
			}
			if err := srv.sendRequest(backendChannel, "exec", ssh.Marshal(struct{ Command string }{command})); err != nil {
				slog.Error("session run error", "error", err)
				break
			}
			ok = true
		case "shell":
			if authKeyOpts.Command == sftpCommand {
				slog.Warn("shell request ignored, command option is set", "command", authKeyOpts.Command)
				break
			}
			command := authKeyOpts.Command
			if asciicastRec != nil && asciicastHeader != nil {
				asciicastHeader.Command = command
				if err := asciicastRec.WriteHeader(asciicastHeader); err != nil {
					slog.Error("failed to write header", "error", err)
					break
				}
				if !ptyRequested {
					if err := asciicastRec.Pause(command); err != nil {
						slog.Error("failed to pause recording", "error", err)
						break
					}
				}
			}
			if command == "" {
				if err := srv.sendRequest(backendChannel, "shell", nil); err != nil {
					slog.Error("session shell error", "error", err)
					break
				}
			} else {
				if err := srv.sendRequest(backendChannel, "exec", ssh.Marshal(struct{ Command string }{command})); err != nil {
					slog.Error("session run error", "error", err)
					break
				}
			}
			ok = true
		case "subsystem":
			var payload struct {
				Subsystem string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				slog.Error("failed to parse subsystem payload", "error", err)
				break
			}
			switch payload.Subsystem {
			case "sftp":
				if authKeyOpts.Command != "" && authKeyOpts.Command != sftpCommand {
					slog.Warn("subsystem request ignored, command option is set", "command", authKeyOpts.Command)
					break
				}
				if asciicastRec != nil && asciicastHeader != nil {
					asciicastHeader.Command = sftpCommand
					if err := asciicastRec.WriteHeader(asciicastHeader); err != nil {
						slog.Error("failed to write header", "error", err)
						break
					}
					if !ptyRequested {
						if err := asciicastRec.Pause(sftpCommand); err != nil {
							slog.Error("failed to pause recording", "error", err)
							break
						}
					}
				}
				if err := srv.sendRequest(backendChannel, req.Type, req.Payload); err != nil {
					slog.Error("failed to request sftp subsystem", "error", err)
					break
				}
				ok = true
			default:
				slog.Warn("unsupported subsystem", "subsystem", payload.Subsystem)
			}
		case "simple@putty.projects.tartarus.org", "winadj@putty.projects.tartarus.org":
			ok = true
		default:
			slog.Warn("unsupported request type", "type", req.Type)
		}
		if req.WantReply {
			_ = req.Reply(ok, nil)
		}
		if ok && !commandStarted && (req.Type == "exec" || req.Type == "shell" || req.Type == "subsystem") {
			commandStarted = true
			go forwardInput()
		}
	}

	return nil
}

func (srv *Server) sendRequest(channel ssh.Channel, name string, payload []byte) error {
	ok, err := channel.SendRequest(name, true, payload)
	if err == nil && !ok {
		err = fmt.Errorf("%s request failed", name)
	}
	return err
}

func (srv *Server) isClientEnvAllowed(authKeyOpts *authkeys.AuthorizedKeyOptions, name string) bool {
	allowed := false
	for _, env := range authKeyOpts.Environments {
		switch env.Sign {
		case "+":
			if authkeys.MatchNamePattern(env.Name, name) {
				allowed = true
			}
		case "-":
			if authkeys.MatchNamePattern(env.Name, name) {
				allowed = false
			}
		default:
			if env.Name == name {
				return false
			}
		}
	}
	return allowed
}

func (srv *Server) handleDirectTCPIP(backendConn *ssh.Client, authKeyOpts *authkeys.AuthorizedKeyOptions, newChannel ssh.NewChannel) error {
	if authKeyOpts.NoPortForwarding {
		_ = newChannel.Reject(ssh.Prohibited, "port forwarding disabled")
		return nil
	}

	var payload struct {
		HostToConnect  string
		PortToConnect  uint32
		OriginatorIP   string
		OriginatorPort uint32
	}
	if err := ssh.Unmarshal(newChannel.ExtraData(), &payload); err != nil {
		_ = newChannel.Reject(ssh.ConnectionFailed, "failed to parse payload")
		return err
	}

	allowed := false
	for _, po := range authKeyOpts.PermitOpens {
		matchHost := authkeys.MatchHostPattern(po.Host, payload.HostToConnect)
		matchPort := authkeys.MatchPortPattern(po.Port, payload.PortToConnect)
		if matchHost && matchPort {
			allowed = true
			break
		}
	}
	if !allowed {
		_ = newChannel.Reject(ssh.Prohibited, "port forwarding not permitted")
		return nil
	}

	backendChannel, backendRequests, err := backendConn.OpenChannel("direct-tcpip", newChannel.ExtraData())
	if err != nil {
		_ = newChannel.Reject(ssh.ConnectionFailed, "internal error")
		return err
	}
	defer func() { _ = backendChannel.Close() }()

	go ssh.DiscardRequests(backendRequests)

	clientChannel, clientRequests, err := newChannel.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = clientChannel.Close() }()

	go ssh.DiscardRequests(clientRequests)

	srv.relayChannels(backendChannel, clientChannel, &srv.metrics.PortForwardsLocalActive, &srv.metrics.PortForwardsLocalTotal)
	return nil
}

func (srv *Server) handleTCPIPForward(backendConn *ssh.Client, authKeyOpts *authkeys.AuthorizedKeyOptions, req *ssh.Request) error {
	if authKeyOpts.NoPortForwarding {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return nil
	}

	var payload struct {
		BindAddr string
		BindPort uint32
	}
	if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return err
	}

	allowed := false
	for _, pl := range authKeyOpts.PermitListens {
		matchHost := authkeys.MatchHostPattern(pl.Host, payload.BindAddr)
		matchPort := authkeys.MatchPortPattern(pl.Port, payload.BindPort)
		if matchHost && matchPort {
			allowed = true
			break
		}
	}
	if !allowed {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return nil
	}

	ok, response, err := backendConn.SendRequest(req.Type, req.WantReply, req.Payload)
	if err != nil {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return err
	}

	if req.WantReply {
		_ = req.Reply(ok, response)
	}

	return nil
}

func (srv *Server) handleForwardedTCPIP(frontendConn *ssh.ServerConn, authKeyOpts *authkeys.AuthorizedKeyOptions, newChannel ssh.NewChannel) error {
	if authKeyOpts.NoPortForwarding {
		_ = newChannel.Reject(ssh.Prohibited, "port forwarding disabled")
		return nil
	}

	var payload struct {
		ConnectedHost  string
		ConnectedPort  uint32
		OriginatorIP   string
		OriginatorPort uint32
	}
	if err := ssh.Unmarshal(newChannel.ExtraData(), &payload); err != nil {
		_ = newChannel.Reject(ssh.ConnectionFailed, "failed to parse payload")
		return err
	}

	allowed := false
	for _, pl := range authKeyOpts.PermitListens {
		matchHost := authkeys.MatchHostPattern(pl.Host, payload.ConnectedHost)
		matchPort := authkeys.MatchPortPattern(pl.Port, payload.ConnectedPort)
		if matchHost && matchPort {
			allowed = true
			break
		}
	}
	if !allowed {
		_ = newChannel.Reject(ssh.Prohibited, "port forwarding not permitted")
		return nil
	}

	clientChannel, clientRequests, err := frontendConn.OpenChannel("forwarded-tcpip", newChannel.ExtraData())
	if err != nil {
		_ = newChannel.Reject(ssh.ConnectionFailed, "failed to open channel to client")
		return err
	}
	defer func() { _ = clientChannel.Close() }()

	go ssh.DiscardRequests(clientRequests)

	backendChannel, backendRequests, err := newChannel.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = backendChannel.Close() }()

	go ssh.DiscardRequests(backendRequests)

	srv.relayChannels(backendChannel, clientChannel, &srv.metrics.PortForwardsRemoteActive, &srv.metrics.PortForwardsRemoteTotal)
	return nil
}

func (srv *Server) handleDirectStreamLocal(backendConn *ssh.Client, authKeyOpts *authkeys.AuthorizedKeyOptions, newChannel ssh.NewChannel) error {
	if authKeyOpts.NoSocketForwarding {
		_ = newChannel.Reject(ssh.Prohibited, "socket forwarding disabled")
		return nil
	}

	var payload struct {
		SocketPath string
		Reserved0  string
		Reserved1  uint32
	}
	if err := ssh.Unmarshal(newChannel.ExtraData(), &payload); err != nil {
		_ = newChannel.Reject(ssh.ConnectionFailed, "failed to parse payload")
		return err
	}

	allowed := false
	for _, pso := range authKeyOpts.PermitSocketOpens {
		if authkeys.MatchPathPattern(pso.Path, payload.SocketPath) {
			allowed = true
			break
		}
	}
	if !allowed {
		_ = newChannel.Reject(ssh.Prohibited, "socket forwarding not permitted")
		return nil
	}

	backendChannel, backendRequests, err := backendConn.OpenChannel("direct-streamlocal@openssh.com", newChannel.ExtraData())
	if err != nil {
		_ = newChannel.Reject(ssh.ConnectionFailed, "internal error")
		return err
	}
	defer func() { _ = backendChannel.Close() }()

	go ssh.DiscardRequests(backendRequests)

	clientChannel, clientRequests, err := newChannel.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = clientChannel.Close() }()

	go ssh.DiscardRequests(clientRequests)

	srv.relayChannels(backendChannel, clientChannel, &srv.metrics.SocketForwardsLocalActive, &srv.metrics.SocketForwardsLocalTotal)
	return nil
}

func (srv *Server) handleStreamLocalForward(backendConn *ssh.Client, authKeyOpts *authkeys.AuthorizedKeyOptions, req *ssh.Request) error {
	if authKeyOpts.NoSocketForwarding {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return nil
	}

	var payload struct {
		SocketPath string
	}
	if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return err
	}

	allowed := false
	for _, psl := range authKeyOpts.PermitSocketListens {
		if authkeys.MatchPathPattern(psl.Path, payload.SocketPath) {
			allowed = true
			break
		}
	}
	if !allowed {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return nil
	}

	ok, response, err := backendConn.SendRequest(req.Type, req.WantReply, req.Payload)
	if err != nil {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return err
	}

	if req.WantReply {
		_ = req.Reply(ok, response)
	}

	return nil
}

func (srv *Server) handleForwardedStreamLocal(frontendConn *ssh.ServerConn, authKeyOpts *authkeys.AuthorizedKeyOptions, newChannel ssh.NewChannel) error {
	if authKeyOpts.NoSocketForwarding {
		_ = newChannel.Reject(ssh.Prohibited, "socket forwarding disabled")
		return nil
	}

	var payload struct {
		SocketPath string
		Reserved0  string
	}
	if err := ssh.Unmarshal(newChannel.ExtraData(), &payload); err != nil {
		_ = newChannel.Reject(ssh.ConnectionFailed, "failed to parse payload")
		return err
	}

	allowed := false
	for _, psl := range authKeyOpts.PermitSocketListens {
		if authkeys.MatchPathPattern(psl.Path, payload.SocketPath) {
			allowed = true
			break
		}
	}
	if !allowed {
		_ = newChannel.Reject(ssh.Prohibited, "socket forwarding not permitted")
		return nil
	}

	clientChannel, clientRequests, err := frontendConn.OpenChannel("forwarded-streamlocal@openssh.com", newChannel.ExtraData())
	if err != nil {
		_ = newChannel.Reject(ssh.ConnectionFailed, "failed to open channel to client")
		return err
	}
	defer func() { _ = clientChannel.Close() }()

	go ssh.DiscardRequests(clientRequests)

	backendChannel, backendRequests, err := newChannel.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = backendChannel.Close() }()

	go ssh.DiscardRequests(backendRequests)

	srv.relayChannels(backendChannel, clientChannel, &srv.metrics.SocketForwardsRemoteActive, &srv.metrics.SocketForwardsRemoteTotal)
	return nil
}

func (srv *Server) relayChannels(ch1, ch2 ssh.Channel, activeMetric *atomic.Int64, totalMetric *atomic.Uint64) {
	if totalMetric != nil {
		totalMetric.Add(1)
	}
	if activeMetric != nil {
		activeMetric.Add(1)
		defer activeMetric.Add(-1)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	relay := func(dst, src ssh.Channel) {
		defer wg.Done()
		defer func() { _ = dst.CloseWrite() }()
		buf := bufferPool.Get()
		defer bufferPool.Put(buf)
		_, _ = io.CopyBuffer(dst, src, buf.([]byte))
	}

	go relay(ch1, ch2)
	go relay(ch2, ch1)

	wg.Wait()
}

func (srv *Server) newFrontendConnection(tcpConn net.Conn) (*ssh.ServerConn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	// Set a read deadline for the initial handshake to mitigate slowloris attacks
	_ = tcpConn.SetReadDeadline(time.Now().Add(frontendLoginTimeout))
	defer func() { _ = tcpConn.SetReadDeadline(time.Time{}) }()

	// Set TCP_NODELAY to disable Nagle's algorithm for low-latency connections
	if tcpConn, ok := tcpConn.(*net.TCPConn); ok {
		if err := tcpConn.SetNoDelay(true); err != nil {
			slog.Warn("failed to set TCP_NODELAY on client connection", "error", err)
		}
	}

	countedConn := &countingConn{
		Conn:         tcpConn,
		bytesRead:    &srv.metrics.ReceivedBytesTotal,
		bytesWritten: &srv.metrics.SentBytesTotal,
	}

	sshConn, channels, requests, err := ssh.NewServerConn(countedConn, srv.sshServerConfig)
	if err != nil {
		return nil, nil, nil, err
	}

	return sshConn, channels, requests, nil
}

func (srv *Server) newBackendConnection(permitconnect authkeys.PermitConnect) (*ssh.Client, error) {
	user, host, port := permitconnect.User, permitconnect.Host, permitconnect.Port
	addr := net.JoinHostPort(host, port)

	dialer := &net.Dialer{Timeout: backendConnectTimeout}
	tcpConn, err := dialer.Dial("tcp", addr)
	if err != nil {
		switch {
		case os.IsTimeout(err):
			srv.metrics.BackendErrorsTimeoutTotal.Add(1)
		case errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "refused"):
			srv.metrics.BackendErrorsRefusedTotal.Add(1)
		default:
			srv.metrics.BackendErrorsOtherTotal.Add(1)
		}
		return nil, err
	}

	// Set a read deadline for the initial handshake to mitigate slowloris attacks
	_ = tcpConn.SetReadDeadline(time.Now().Add(backendConnectTimeout))
	defer func() { _ = tcpConn.SetReadDeadline(time.Time{}) }()

	// Set TCP_NODELAY to disable Nagle's algorithm for low-latency connections
	if tcpConn, ok := tcpConn.(*net.TCPConn); ok {
		if err := tcpConn.SetNoDelay(true); err != nil {
			slog.Warn("failed to set TCP_NODELAY on backend connection", "error", err)
		}
	}

	sshClientConfig := *srv.sshClientConfig
	sshClientConfig.User = user
	sshClientConfig.Auth = []ssh.AuthMethod{ssh.PublicKeys(srv.signers...)}

	// Populate the client's host key algorithms from known_hosts if available
	if algos, err := srv.hostKeyAlgorithms(addr); err == nil {
		sshClientConfig.HostKeyAlgorithms = algos
		slog.Debug("using host key algorithms from known_hosts", "host", addr, "algorithms", algos)
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(tcpConn, addr, &sshClientConfig)
	if err != nil {
		_ = tcpConn.Close()
		switch {
		case os.IsTimeout(err):
			srv.metrics.BackendErrorsTimeoutTotal.Add(1)
		case strings.Contains(err.Error(), "unable to authenticate"):
			srv.metrics.BackendErrorsFailedAuthTotal.Add(1)
		case !errors.As(err, new(*knownhosts.KeyError)):
			srv.metrics.BackendErrorsOtherTotal.Add(1)
		}
		return nil, err
	}

	// Learn the host keys announced by the backend
	if srv.config.UnknownHostsPolicy == "tofu" {
		reqs = srv.interceptHostKeys(sshConn, reqs, addr)
	}

	return ssh.NewClient(sshConn, chans, reqs), nil
}

func (srv *Server) publicKeyCallback(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	authReq := authRequest{
		user:              conn.User(),
		remoteAddr:        conn.RemoteAddr(),
		sessionID:         srv.shortSessionID(conn),
		pubKey:            string(key.Marshal()),
		pubKeyFingerprint: ssh.FingerprintSHA256(key),
	}

	decision := srv.authorizePublicKey(authReq)
	if !decision.allowed() {
		switch decision.denyReason {
		case authDenyReasonUnknownKey:
			srv.metrics.AuthFailuresUnknownKeyTotal.Add(1)
		case authDenyReasonInvalidBackend:
			srv.metrics.AuthFailuresInvalidBackendTotal.Add(1)
		case authDenyReasonDeniedStartTime:
			srv.metrics.AuthFailuresDeniedStartTimeTotal.Add(1)
		case authDenyReasonDeniedExpiryTime:
			srv.metrics.AuthFailuresDeniedExpiryTimeTotal.Add(1)
		case authDenyReasonDeniedTimeWindow:
			srv.metrics.AuthFailuresDeniedTimeWindowTotal.Add(1)
		case authDenyReasonDeniedSource:
			srv.metrics.AuthFailuresDeniedSourceTotal.Add(1)
		case authDenyReasonDeniedTOTP:
			srv.metrics.AuthFailuresDeniedTOTPTotal.Add(1)
		default:
			srv.metrics.AuthFailuresDeniedBackendTotal.Add(1)
		}

		switch decision.denyReason {
		case authDenyReasonUnknownKey:
			slog.Info("access denied, not in authorized keys list",
				"backend", authReq.user,
				"remote_addr", authReq.remoteAddr,
				"session_id", authReq.sessionID,
				"fingerprint", authReq.pubKeyFingerprint,
			)
		case authDenyReasonInvalidBackend:
			slog.Info("access denied, invalid backend format",
				"backend", authReq.user,
				"remote_addr", authReq.remoteAddr,
				"session_id", authReq.sessionID,
				"fingerprint", authReq.pubKeyFingerprint,
			)
		default:
			slog.Info("access denied",
				"reason", string(decision.denyReason),
				"backend", authReq.user,
				"remote_addr", authReq.remoteAddr,
				"session_id", authReq.sessionID,
				"fingerprint", authReq.pubKeyFingerprint,
				"comment", decision.pubKeyComment,
			)
		}
		return nil, fmt.Errorf("public key not authorized")
	}

	authConn := &authConnection{
		authRequest:   authReq,
		pubKeyOpts:    decision.pubKeyOpts,
		pubKeyComment: decision.pubKeyComment,
	}

	return &ssh.Permissions{ExtraData: map[any]any{authConnectionKey{}: authConn}}, nil
}

func (srv *Server) verifiedPublicKeyCallback(conn ssh.ConnMetadata, key ssh.PublicKey, permissions *ssh.Permissions, signatureAlgorithm string) (*ssh.Permissions, error) {
	if permissions != nil {
		if authConn, ok := permissions.ExtraData[authConnectionKey{}].(*authConnection); ok {
			if authConn.pubKeyOpts.TOTP != "" {
				return nil, srv.requireTOTP(authConn, permissions, signatureAlgorithm)
			}
			srv.allowAccess(authConn, signatureAlgorithm)
		}
	}
	return permissions, nil
}

func (srv *Server) requireTOTP(authConn *authConnection, permissions *ssh.Permissions, signatureAlgorithm string) error {
	slog.Info("TOTP code required",
		"backend", authConn.user,
		"remote_addr", authConn.remoteAddr,
		"session_id", authConn.sessionID,
		"fingerprint", authConn.pubKeyFingerprint,
		"comment", authConn.pubKeyComment,
	)

	callback := func(conn ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		answers, err := challenge("", "", []string{"TOTP code: "}, []bool{false})
		if err != nil {
			return nil, err
		}
		if err := srv.totp.verify(authConn.pubKeyOpts.TOTP, answers[0]); err != nil {
			srv.metrics.AuthFailuresDeniedTOTPTotal.Add(1)
			slog.Info("access denied",
				"reason", string(authDenyReasonDeniedTOTP),
				"backend", authConn.user,
				"remote_addr", authConn.remoteAddr,
				"session_id", authConn.sessionID,
				"fingerprint", authConn.pubKeyFingerprint,
				"comment", authConn.pubKeyComment,
				"error", err,
			)
			return nil, fmt.Errorf("TOTP code not accepted")
		}
		srv.allowAccess(authConn, signatureAlgorithm)
		return permissions, nil
	}
	return &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{KeyboardInteractiveCallback: callback}}
}

func (srv *Server) allowAccess(authConn *authConnection, signatureAlgorithm string) {
	srv.metrics.AuthSuccessesTotal.Add(1)
	slog.Info("access allowed",
		"backend", authConn.user,
		"remote_addr", authConn.remoteAddr,
		"session_id", authConn.sessionID,
		"fingerprint", authConn.pubKeyFingerprint,
		"signature_algorithm", signatureAlgorithm,
		"comment", authConn.pubKeyComment,
	)
}

func (srv *Server) authorizePublicKey(authReq authRequest) authDecision {
	srv.authKeysMu.RLock()
	authKeyEntries, ok := srv.authKeysDB[authReq.pubKey]
	srv.authKeysMu.RUnlock()
	if !ok {
		return authDecision{denyReason: authDenyReasonUnknownKey}
	}

	backend, err := authkeys.ParsePermitConnect(authReq.user)
	if err != nil {
		return authDecision{denyReason: authDenyReasonInvalidBackend}
	}

	remoteHost := ""
	if authReq.remoteAddr != nil && slices.ContainsFunc(authKeyEntries,
		func(e authkeys.AuthorizedKey) bool { return len(e.Froms) > 0 }) {
		remoteHost, _, _ = net.SplitHostPort(authReq.remoteAddr.String())
	}

	decision := authDecision{denyReason: authDenyReasonDeniedBackend}
	now := time.Now()
	for _, entry := range authKeyEntries {
		decision.pubKeyComment = entry.Comment

		if entry.StartTime != nil && now.Before(*entry.StartTime) {
			decision.denyReason = authDenyReasonDeniedStartTime
			continue
		}

		if entry.ExpiryTime != nil && now.After(*entry.ExpiryTime) {
			decision.denyReason = authDenyReasonDeniedExpiryTime
			continue
		}

		if entry.TimeWindow != nil && !entry.TimeWindow.Contains(now) {
			decision.denyReason = authDenyReasonDeniedTimeWindow
			continue
		}

		if len(entry.Froms) > 0 {
			fromAllowed := false
			for _, pattern := range entry.Froms {
				negated := strings.HasPrefix(pattern, "!")
				if negated {
					pattern = pattern[1:]
				}
				if authkeys.MatchHostPattern(pattern, remoteHost) {
					if negated {
						fromAllowed = false
						break
					}
					fromAllowed = true
				}
			}
			if !fromAllowed {
				decision.denyReason = authDenyReasonDeniedSource
				continue
			}
		}

		backendAllowed := false
		for _, pattern := range entry.PermitConnects {
			if authkeys.MatchPermitConnect(pattern, backend) {
				backendAllowed = true
				break
			}
		}
		if !backendAllowed {
			decision.denyReason = authDenyReasonDeniedBackend
			continue
		}

		if entry.TOTP != "" && srv.totp == nil {
			decision.denyReason = authDenyReasonDeniedTOTP
			return decision
		}

		return authDecision{pubKeyOpts: entry.AuthorizedKeyOptions, pubKeyComment: entry.Comment}
	}

	return decision
}

func (srv *Server) revalidateActiveConnections() {
	srv.connMap.Range(func(key, value any) bool {
		authConn, ok := value.(*authConnection)
		if !ok {
			return true
		}

		decision := srv.authorizePublicKey(authConn.authRequest)
		if decision.allowed() {
			return true
		}

		conn, ok := key.(net.Conn)
		if !ok {
			return true
		}

		if _, loaded := srv.connMap.LoadAndDelete(key); loaded {
			slog.Info("closing connection, no longer authorized",
				"reason", string(decision.denyReason),
				"backend", authConn.user,
				"remote_addr", authConn.remoteAddr,
				"session_id", authConn.sessionID,
				"fingerprint", authConn.pubKeyFingerprint,
				"comment", decision.pubKeyComment,
			)
			_ = conn.Close()
		}

		return true
	})
}

func (srv *Server) revalidateActiveConnectionsWorker() {
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				srv.revalidateActiveConnections()
			case <-srv.ctx.Done():
				return
			}
		}
	}()
}

func (srv *Server) hostKeyCallback(host string, remote net.Addr, key ssh.PublicKey) error {
	srv.hostKeysMu.RLock()
	hkDB := srv.hostKeysDB
	srv.hostKeysMu.RUnlock()

	if cbErr := hkDB.cb(host, remote, key); cbErr != nil {
		var khErr *knownhosts.KeyError
		if !errors.As(cbErr, &khErr) {
			return cbErr
		}

		// Host key mismatch
		if len(khErr.Want) > 0 {
			srv.metrics.BackendErrorsMismatchedHostkeyTotal.Add(1)
			return khErr
		}

		// Host is unknown
		switch srv.config.UnknownHostsPolicy {
		case "tofu":
			if err := srv.addKnownHost(host, remote, key); err != nil {
				return err
			}
		case "strict":
			fallthrough
		default:
			srv.metrics.BackendErrorsUnknownHostTotal.Add(1)
			return khErr
		}
	}

	return nil
}

func (srv *Server) addKnownHost(host string, remote net.Addr, key ssh.PublicKey) error {
	srv.hostKeysMu.Lock()
	defer srv.hostKeysMu.Unlock()

	f, err := os.OpenFile(srv.config.KnownHostsFile, os.O_APPEND|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	line := knownhosts.Line([]string{host}, key)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if string(sc.Bytes()) == line {
			return nil
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}

	last := []byte{'\n'}
	if _, err := f.Seek(-1, io.SeekEnd); err == nil {
		if _, err := f.Read(last); err != nil {
			return err
		}
	}
	line += "\n"
	if last[0] != '\n' {
		line = "\n" + line
	}
	if _, err = f.Write([]byte(line)); err != nil {
		return err
	}

	slog.Warn("added new host key to known hosts",
		"host", host,
		"remote_addr", remote,
		"fingerprint", ssh.FingerprintSHA256(key),
		"public_key", srv.marshalAuthorizedKey(key),
	)

	return nil
}

func (srv *Server) hostKeyAlgorithms(host string) ([]string, error) {
	srv.hostKeysMu.RLock()
	hkDB := srv.hostKeysDB
	srv.hostKeysMu.RUnlock()

	remote := &net.TCPAddr{IP: net.IPv4zero, Port: 22}

	if cbErr := hkDB.cb(host, remote, hostKeyProbe{}); cbErr != nil {
		var khErr *knownhosts.KeyError
		if errors.As(cbErr, &khErr) && len(khErr.Want) > 0 {
			// Prefer cert algorithms when a CA matches as OpenSSH's order_hostkeyalgs does.
			// Prefer base algorithms otherwise because Go's knownhosts does not fall back to the cert's key.
			certAlgos := make([]string, 0, len(khErr.Want))
			baseAlgos := make([]string, 0, len(khErr.Want))
			seen := make(map[string]struct{}, len(khErr.Want)*2)
			addBase := func(algo string) {
				if _, ok := seen[algo]; !ok {
					seen[algo] = struct{}{}
					baseAlgos = append(baseAlgos, algo)
				}
			}
			addCert := func(algo string) {
				if _, ok := seen[algo]; !ok {
					seen[algo] = struct{}{}
					certAlgos = append(certAlgos, algo)
				}
			}
			hasCA := false
			for _, want := range khErr.Want {
				if _, isCA := hkDB.caLines[want.Line]; isCA {
					hasCA = true
					// A CA can sign any key type, so we cannot infer the host certificate algorithm from the CA key.
					// Prefer all cert algorithms, matching OpenSSH's order_hostkeyalgs behavior for @cert-authority.
					supported := ssh.SupportedAlgorithms().HostKeys
					if slices.Contains(supported, ssh.CertAlgoMLDSA44Ed25519) {
						addCert(ssh.CertAlgoMLDSA44Ed25519)
					}
					addCert(ssh.CertAlgoECDSA384v01)
					addCert(ssh.CertAlgoED25519v01)
					addCert(ssh.CertAlgoECDSA256v01)
					addCert(ssh.CertAlgoECDSA521v01)
					addCert(ssh.CertAlgoSKED25519v01)
					addCert(ssh.CertAlgoSKECDSA256v01)
					addCert(ssh.CertAlgoRSASHA512v01)
					addCert(ssh.CertAlgoRSASHA256v01)
					for _, cert := range []string{ssh.CertAlgoMLDSA44v01Go, ssh.CertAlgoMLDSA65v01Go, ssh.CertAlgoMLDSA87v01Go} {
						if slices.Contains(supported, cert) {
							addCert(cert)
						}
					}
					continue
				}
				switch want.Key.Type() {
				case ssh.KeyAlgoMLDSA44Ed25519:
					addBase(ssh.KeyAlgoMLDSA44Ed25519)
					addCert(ssh.CertAlgoMLDSA44Ed25519)
				case ssh.KeyAlgoECDSA384:
					addBase(ssh.KeyAlgoECDSA384)
					addCert(ssh.CertAlgoECDSA384v01)
				case ssh.KeyAlgoED25519:
					addBase(ssh.KeyAlgoED25519)
					addCert(ssh.CertAlgoED25519v01)
				case ssh.KeyAlgoECDSA256:
					addBase(ssh.KeyAlgoECDSA256)
					addCert(ssh.CertAlgoECDSA256v01)
				case ssh.KeyAlgoECDSA521:
					addBase(ssh.KeyAlgoECDSA521)
					addCert(ssh.CertAlgoECDSA521v01)
				case ssh.KeyAlgoSKED25519:
					addBase(ssh.KeyAlgoSKED25519)
					addCert(ssh.CertAlgoSKED25519v01)
				case ssh.KeyAlgoSKECDSA256:
					addBase(ssh.KeyAlgoSKECDSA256)
					addCert(ssh.CertAlgoSKECDSA256v01)
				case ssh.KeyAlgoRSA:
					addBase(ssh.KeyAlgoRSASHA512)
					addCert(ssh.CertAlgoRSASHA512v01)
					addBase(ssh.KeyAlgoRSASHA256)
					addCert(ssh.CertAlgoRSASHA256v01)
				case ssh.KeyAlgoMLDSA44:
					addBase(ssh.KeyAlgoMLDSA44)
					addCert(ssh.CertAlgoMLDSA44v01Go)
				case ssh.KeyAlgoMLDSA65:
					addBase(ssh.KeyAlgoMLDSA65)
					addCert(ssh.CertAlgoMLDSA65v01Go)
				case ssh.KeyAlgoMLDSA87:
					addBase(ssh.KeyAlgoMLDSA87)
					addCert(ssh.CertAlgoMLDSA87v01Go)
				}
			}
			// Prefer the composite key
			if i := slices.Index(baseAlgos, ssh.KeyAlgoMLDSA44Ed25519); i > 0 {
				baseAlgos = slices.Concat(baseAlgos[i:i+1], baseAlgos[:i], baseAlgos[i+1:])
			}
			if hasCA {
				return append(certAlgos, baseAlgos...), nil
			}
			return append(baseAlgos, certAlgos...), nil
		}
	}

	return nil, fmt.Errorf("no host key algorithms available for %s", host)
}

func (srv *Server) loadBanner(path string) (string, error) {
	path = filepath.Clean(path)

	banner, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read banner file: %w", err)
	}

	return string(ansi.StripEscapes(banner)), nil
}

func (srv *Server) bannerCallback(conn ssh.ConnMetadata) string {
	srv.bannerMu.RLock()
	defer srv.bannerMu.RUnlock()

	return srv.banner
}

func (srv *Server) marshalAuthorizedKey(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func (srv *Server) shortSessionID(conn ssh.ConnMetadata) string {
	id := conn.SessionID()
	return hex.EncodeToString(id[:min(len(id), 10)])
}

func (srv *Server) fileWatcher() {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		slog.Error("failed to create file watcher", "error", err)
		return
	}

	authorizedKeysFile := filepath.Clean(srv.config.AuthorizedKeysFile)
	knownHostsFile := filepath.Clean(srv.config.KnownHostsFile)

	var bannerFile string
	if srv.config.BannerFile != "" {
		bannerFile = filepath.Clean(srv.config.BannerFile)
	}

	dirs := map[string]struct{}{}
	dirs[filepath.Dir(authorizedKeysFile)] = struct{}{}
	dirs[filepath.Dir(knownHostsFile)] = struct{}{}
	if bannerFile != "" {
		dirs[filepath.Dir(bannerFile)] = struct{}{}
	}
	for dir := range dirs {
		if err := watcher.Add(dir); err != nil {
			slog.Error("failed to watch directory", "dir", dir, "error", err)
		}
	}

	go func() {
		defer func() { _ = watcher.Close() }()

		waitFor := 100 * time.Millisecond
		timers := make(map[string]*time.Timer)

		for {
			select {
			case event, ok := <-watcher.Events:
				if !ok {
					return
				}

				if !event.Has(fsnotify.Create) && !event.Has(fsnotify.Write) {
					continue
				}

				file := filepath.Clean(event.Name)
				if file != authorizedKeysFile && file != knownHostsFile && file != bannerFile {
					continue
				}

				t, ok := timers[file]

				if !ok {
					file := file
					t = time.AfterFunc(math.MaxInt64, func() {
						if srv.ctx.Err() != nil {
							return
						}

						switch file {
						case authorizedKeysFile:
							authKeysDB, err := srv.newAuthorizedKeysDB(file)
							if err != nil {
								slog.Error("error reloading authorized keys file", "error", err)
							} else {
								srv.authKeysMu.Lock()
								srv.authKeysDB = authKeysDB
								srv.authKeysMu.Unlock()
								srv.revalidateActiveConnections()
								slog.Debug("reloaded authorized keys file", "file", file)
							}
						case knownHostsFile:
							hostKeysDB, err := srv.newHostKeysDB(file)
							if err != nil {
								slog.Error("error reloading known hosts file", "error", err)
							} else {
								srv.hostKeysMu.Lock()
								srv.hostKeysDB = hostKeysDB
								srv.hostKeysMu.Unlock()
								slog.Debug("reloaded known hosts file", "file", file)
							}
						case bannerFile:
							banner, err := srv.loadBanner(file)
							if err != nil {
								slog.Error("error reloading banner file", "error", err)
							} else {
								srv.bannerMu.Lock()
								srv.banner = banner
								srv.bannerMu.Unlock()
								slog.Debug("reloaded banner file", "file", file)
							}
						}
						debug.FreeOSMemory()
					})
					t.Stop()

					timers[file] = t
				}

				t.Reset(waitFor)
			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}
				slog.Error("file watcher error", "error", err)
			case <-srv.ctx.Done():
				return
			}
		}
	}()
}

func (srv *Server) diskCleanup() (ok bool, deleted bool, err error) {
	if err := os.MkdirAll(srv.config.RecordingsDir, 0700); err != nil {
		return false, false, err
	}

	type recording struct {
		path    string
		size    int64
		modTime time.Time
	}
	var files []recording
	var dirs []string

	err = filepath.WalkDir(srv.config.RecordingsDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			dirs = append(dirs, path)
			return nil
		}
		name := strings.TrimSuffix(filepath.Base(path), ".tmp")
		if !strings.HasSuffix(name, ".cast.gz") {
			return nil
		}
		if srv.config.NodeID != "" {
			name = strings.TrimSuffix(name, ".cast.gz")
			parts := strings.SplitN(name, "-", 3)
			if len(parts) != 3 || parts[2] != srv.config.NodeID {
				return nil
			}
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		files = append(files, recording{path: path, size: info.Size(), modTime: info.ModTime()})
		return nil
	})
	if err != nil {
		return false, false, err
	}

	// Prune empty directories
	defer func() {
		if !deleted {
			return
		}
		for _, v := range slices.Backward(dirs[1:]) {
			_ = os.Remove(v)
		}
	}()

	slices.SortFunc(files, func(a, b recording) int {
		return a.modTime.Compare(b.modTime)
	})

	// Remove files older than the configured retention time
	if srv.config.RecordingsRetentionTime > 0 {
		cutoffTime := time.Now().Add(-srv.config.RecordingsRetentionTime)
		remaining := files[:0]
		for _, file := range files {
			if file.modTime.Before(cutoffTime) {
				if err := os.Remove(file.path); err != nil && !os.IsNotExist(err) {
					slog.Error("failed to remove recording", "file", file.path, "error", err)
					remaining = append(remaining, file)
					continue
				}
				deleted = true
				slog.Debug("removed recording", "file", filepath.Base(file.path), "age", time.Since(file.modTime))
			} else {
				remaining = append(remaining, file)
			}
		}
		files = remaining
	}

	// Remove oldest files until disk usage is below the threshold
	if srv.recordingsMaxPercent > 0 {
		usage, err := disk.GetDiskUsage(srv.config.RecordingsDir)
		if err != nil {
			return false, deleted, err
		}
		if usage > srv.recordingsMaxPercent {
			slog.Warn("disk usage above threshold, cleaning up oldest recordings",
				"usage", fmt.Sprintf("%.1f%%", usage),
				"threshold", fmt.Sprintf("%.1f%%", srv.recordingsMaxPercent))
			for _, file := range files {
				if err := os.Remove(file.path); err != nil && !os.IsNotExist(err) {
					slog.Error("failed to remove recording", "file", file.path, "error", err)
					continue
				}
				deleted = true
				slog.Debug("removed recording", "file", filepath.Base(file.path))
				usage, err = disk.GetDiskUsage(srv.config.RecordingsDir)
				if err != nil {
					return false, deleted, err
				}
				if usage <= srv.recordingsMaxPercent {
					slog.Info("disk usage back below threshold",
						"usage", fmt.Sprintf("%.1f%%", usage),
						"threshold", fmt.Sprintf("%.1f%%", srv.recordingsMaxPercent))
					return true, deleted, nil
				}
			}
			return false, deleted, nil
		}
	}

	// Remove oldest files until total size is below the threshold
	if srv.recordingsMaxBytes > 0 {
		var total int64
		for _, file := range files {
			total += file.size
		}
		if total > srv.recordingsMaxBytes {
			slog.Warn("recordings size above threshold, cleaning up oldest recordings",
				"size", bytesize.Format(total),
				"threshold", bytesize.Format(srv.recordingsMaxBytes))
			for _, file := range files {
				if err := os.Remove(file.path); err != nil && !os.IsNotExist(err) {
					slog.Error("failed to remove recording", "file", file.path, "error", err)
					continue
				}
				deleted = true
				slog.Debug("removed recording", "file", filepath.Base(file.path))
				if total -= file.size; total <= srv.recordingsMaxBytes {
					slog.Info("recordings size back below threshold",
						"size", bytesize.Format(total),
						"threshold", bytesize.Format(srv.recordingsMaxBytes))
					return true, deleted, nil
				}
			}
			return false, deleted, nil
		}
	}

	return true, deleted, nil
}

func (srv *Server) diskCleanupWorker() {
	hasPolicy := srv.config.RecordingsRetentionTime > 0 || srv.recordingsMaxPercent > 0 || srv.recordingsMaxBytes > 0
	if srv.config.RecordingsDir == "" || !hasPolicy {
		return
	}

	go func() {
		timer := time.NewTimer(time.Hour + rand.N(time.Hour)) // #nosec G404
		defer timer.Stop()

		for {
			select {
			case <-timer.C:
				if _, _, err := srv.diskCleanup(); err != nil {
					slog.Error("disk cleanup failed", "error", err)
				}
				timer.Reset(time.Hour + rand.N(time.Hour)) // #nosec G404
			case <-srv.ctx.Done():
				return
			}
		}
	}()
}
