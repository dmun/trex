package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

const (
	defaultRexPort       = "7297"
	controlSubprotocol   = "rex.control.v1"
	terminalSubprotocol  = "rex.data.terminal.v1"
	clientAPIRevision    = 21
	defaultMaxMessageLen = 1048576
)

type serverInfo struct {
	Endpoint string `json:"endpoint"`
	API      int    `json:"api_revision"`
}

type dialCandidate struct {
	baseWSURL string
	unixPath  string
	account   string
	display   string
}

type welcomeLimits struct {
	MaxMessageBytes int64 `json:"max_message_bytes"`
}

type welcomeMsg struct {
	Type        string        `json:"type"`
	Protocol    string        `json:"protocol"`
	Limits      welcomeLimits `json:"limits"`
	APIRevision int           `json:"api_revision"`
}

func ServerStatus() (serverInfo, error) {
	out, err := exec.Command("rex", "server", "status", "--json").Output()
	if err != nil {
		return serverInfo{}, err
	}
	var res serverInfo
	if err := json.Unmarshal(out, &res); err != nil {
		return serverInfo{}, err
	}
	if res.Endpoint == "" {
		return serverInfo{}, errors.New("rex server status returned empty endpoint")
	}
	return res, nil
}

func resolveServerTarget(serverFlag string) (string, error) {
	if s := strings.TrimSpace(serverFlag); s != "" {
		return s, nil
	}
	if s := strings.TrimSpace(os.Getenv("REX_SERVER")); s != "" {
		return s, nil
	}
	info, err := ServerStatus()
	if err != nil {
		return "", fmt.Errorf("connection to local rex server failed, is it running? (%w)", err)
	}
	return info.Endpoint, nil
}

func formatHost(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func parseServerCandidates(raw string) ([]dialCandidate, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty server address")
	}

	if strings.HasPrefix(raw, "unix://") {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid unix server address %q: %w", raw, err)
		}
		path := u.Path
		if path == "" {
			return nil, fmt.Errorf("invalid unix server address %q: missing socket path", raw)
		}
		return []dialCandidate{{
			baseWSURL: "ws://localhost",
			unixPath:  path,
			display:   raw,
		}}, nil
	}

	makeCand := func(wsScheme, httpScheme, host, port, pathPrefix, account string) dialCandidate {
		hostPort := formatHost(host)
		if port != "" {
			hostPort = net.JoinHostPort(host, port)
		}
		displayHost := hostPort
		if account != "" {
			displayHost = account + "@" + hostPort
		}
		return dialCandidate{
			baseWSURL: wsScheme + "://" + hostPort + pathPrefix,
			account:   account,
			display:   httpScheme + "://" + displayHost + pathPrefix,
		}
	}

	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid server address %q: %w", raw, err)
		}
		host := u.Hostname()
		if host == "" {
			return nil, fmt.Errorf("invalid server address %q: missing host", raw)
		}
		port := u.Port()
		pathPrefix := strings.TrimRight(u.Path, "/")
		account := ""
		if u.User != nil {
			account = u.User.Username()
		}

		var wsScheme, httpScheme string
		switch strings.ToLower(u.Scheme) {
		case "https", "wss":
			wsScheme, httpScheme = "wss", "https"
		case "http", "ws":
			wsScheme, httpScheme = "ws", "http"
		default:
			return nil, fmt.Errorf("unsupported server scheme %q", u.Scheme)
		}

		if port != "" {
			return []dialCandidate{
				makeCand(wsScheme, httpScheme, host, port, pathPrefix, account),
			}, nil
		}
		return []dialCandidate{
			makeCand(wsScheme, httpScheme, host, "", pathPrefix, account),
			makeCand(wsScheme, httpScheme, host, defaultRexPort, pathPrefix, account),
		}, nil
	}

	// Bare host or [user@]host[:port] without scheme: probe HTTPS 443, HTTPS 7297, HTTP 7297
	// (or HTTPS/HTTP on the given port if a port was specified), matching the official rex CLI.
	u, err := url.Parse("https://" + raw)
	if err != nil {
		return nil, fmt.Errorf("invalid server address %q: %w", raw, err)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("invalid server address %q: missing host", raw)
	}
	port := u.Port()
	pathPrefix := strings.TrimRight(u.Path, "/")
	account := ""
	if u.User != nil {
		account = u.User.Username()
	}

	if port != "" {
		return []dialCandidate{
			makeCand("wss", "https", host, port, pathPrefix, account),
			makeCand("ws", "http", host, port, pathPrefix, account),
		}, nil
	}
	return []dialCandidate{
		makeCand("wss", "https", host, "", pathPrefix, account),
		makeCand("wss", "https", host, defaultRexPort, pathPrefix, account),
		makeCand("ws", "http", host, defaultRexPort, pathPrefix, account),
	}, nil
}

func newHTTPClientForCandidate(c dialCandidate) *http.Client {
	if c.unixPath != "" {
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", c.unixPath)
			},
		}
		return &http.Client{Transport: tr}
	}
	return &http.Client{}
}

func subprotocolsFor(proto, account string) []string {
	if account != "" {
		return []string{proto, "rex.as." + account}
	}
	return []string{proto}
}

func dialWS(ctx context.Context, hc *http.Client, baseWSURL, path, subprotocol, account string) (*websocket.Conn, error) {
	conn, _, err := websocket.Dial(ctx, baseWSURL+path, &websocket.DialOptions{
		HTTPClient:   hc,
		Subprotocols: subprotocolsFor(subprotocol, account),
	})
	return conn, err
}

func Dial(ctx context.Context, target string) (*Client, error) {
	candidates, err := parseServerCandidates(target)
	if err != nil {
		return nil, err
	}

	var (
		control *websocket.Conn
		chosen  dialCandidate
		hc      *http.Client
		errs    []error
	)

	for _, cand := range candidates {
		attemptCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		candidateHC := newHTTPClientForCandidate(cand)
		conn, dialErr := dialWS(attemptCtx, candidateHC, cand.baseWSURL, "/api/control", controlSubprotocol, cand.account)
		cancel()
		if dialErr != nil {
			errs = append(errs, fmt.Errorf("probing %s: %w", cand.display, dialErr))
			continue
		}
		control = conn
		chosen = cand
		hc = candidateHC
		break
	}

	if control == nil {
		return nil, fmt.Errorf("connecting to rex server %q:\n%w", target, errors.Join(errs...))
	}

	handshakeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	err = wsjson.Write(handshakeCtx, control, hello{
		Type:        "hello",
		APIRevision: clientAPIRevision,
		Client: clientInfo{
			Kind:     "cli",
			Platform: runtime.GOOS,
			Name:     "trex",
			Version:  "0.1.0",
		},
	})
	if err != nil {
		control.CloseNow()
		return nil, fmt.Errorf("control hello: %w", err)
	}

	var w welcomeMsg
	if err := wsjson.Read(handshakeCtx, control, &w); err != nil {
		control.CloseNow()
		return nil, fmt.Errorf("control welcome: %w", err)
	}
	if w.Type != "welcome" || w.Protocol != controlSubprotocol {
		control.CloseNow()
		return nil, fmt.Errorf("unexpected control welcome: type=%q protocol=%q", w.Type, w.Protocol)
	}

	maxMsgBytes := w.Limits.MaxMessageBytes
	if maxMsgBytes < 65536 {
		maxMsgBytes = defaultMaxMessageLen
	}
	control.SetReadLimit(maxMsgBytes)

	loopCtx, loopCancel := context.WithCancel(context.Background())
	c := &Client{
		endpoint:   chosen.display,
		baseWSURL:  chosen.baseWSURL,
		account:    chosen.account,
		httpClient: hc,
		control:    control,
		pending:    make(map[string]chan response),
		events:     make(chan eventEnvelope, 128),
		done:       make(chan struct{}),
		loopCancel: loopCancel,
	}
	go c.readLoop(loopCtx)

	return c, nil
}
