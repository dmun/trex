package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"golang.org/x/term"
)

type serverInfo struct {
	Endpoint string `json:"endpoint"`
	API      int    `json:"api_revision"`
}

type Client struct {
	serverInfo serverInfo
	httpClient *http.Client
	control    *websocket.Conn
	nextID     atomic.Uint64
}

type clientInfo struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type hello struct {
	Type        string     `json:"type"`
	APIRevision int        `json:"api_revision"`
	Client      clientInfo `json:"client"`
}

type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Status  int    `json:"status"`
}

func (e *APIError) Error() string { return e.Message }

type request struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	Method  string `json:"method"`
	Payload any    `json:"payload,omitempty"`
}

type response struct {
	Type    string          `json:"type"`
	ID      string          `json:"id,omitempty"`
	Seq     int64           `json:"seq,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
	Error   *APIError       `json:"error,omitempty"`
}

type sessionRef struct {
	SessionID string `json:"session_id"`
	Label     string `json:"label"`
}

type sessionListResult struct {
	Sessions []sessionRef `json:"sessions"`
}

type attachedSession struct {
	Session sessionRef  `json:"session"`
	View    sessionView `json:"view"`
}

type sessionView struct {
	Revision       int             `json:"revision"`
	SessionID      string          `json:"session_id"`
	Label          string          `json:"label"`
	ActiveWindowID string          `json:"active_window_id"`
	Windows        []sessionWindow `json:"windows"`
}

type sessionWindow struct {
	WindowID       string `json:"window_id"`
	Label          string `json:"label"`
	FocusedBlockID string `json:"focused_block_id"`
}

type dataTicketRequest struct {
	CreatorName string `json:"creator_name"`
	DataRefID   string `json:"data_ref_id"`
	Subprotocol string `json:"subprotocol,omitempty"`
}

type dataTicket struct {
	SessionID   string `json:"session_id"`
	BlockID     string `json:"block_id"`
	DataRefID   string `json:"data_ref_id"`
	Subprotocol string `json:"subprotocol,omitempty"`
	Ticket      string `json:"ticket"`
	ExpiresInMs uint32 `json:"expires_in_ms"`
}

type sessionBootstrapParams struct {
	EventScope         string              `json:"event_scope"`
	PreferredSessionID string              `json:"preferred_session_id,omitempty"`
	AttachSessionIDs   []string            `json:"attach_session_ids,omitempty"`
	DataTickets        []dataTicketRequest `json:"data_tickets,omitempty"`
}

type sessionBootstrapResult struct {
	ClientID         string            `json:"client_id"`
	ServerStatus     json.RawMessage   `json:"server_status"`
	AttachAll        sessionListResult `json:"attach_all"`
	SelectedSession  *attachedSession  `json:"selected_session"`
	AttachedSessions []attachedSession `json:"attached_sessions"`
	DataTickets      []dataTicket      `json:"data_tickets"`
}

type dataConnectParams struct {
	SessionID   string `json:"session_id"`
	BlockID     string `json:"block_id"`
	DataRefID   string `json:"data_ref_id"`
	Subprotocol string `json:"subprotocol,omitempty"`
}

type writeParams struct {
	SessionID string `json:"session_id"`
	BlockID   string `json:"block_id"`
	Args      any    `json:"args"`
}

type dataConnectResult struct {
	Ticket      string `json:"ticket"`
	ExpiresInMs uint32 `json:"expires_in_ms"`
}

func ServerStatus() (serverInfo, error) {
	out, err := exec.Command("rex", "server", "status", "--json").Output()
	if err != nil {
		return serverInfo{}, err
	}
	res := serverInfo{}
	_ = json.Unmarshal(out, &res)
	return res, nil
}

func (c *Client) Close() {
	c.control.CloseNow()
}

func Dial(ctx context.Context, s serverInfo) (Client, error) {
	u, _ := url.Parse(s.Endpoint)
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", u.Path)
	}}
	c := Client{
		serverInfo: s,
		httpClient: &http.Client{Transport: tr},
	}

	control, err := dialWS(ctx, c.httpClient, "/api/control", "rex.control.v1")
	if err != nil {
		return Client{}, err
	}
	c.control = control

	err = wsjson.Write(ctx, control, hello{
		Type:        "hello",
		APIRevision: 21,
		Client:      clientInfo{"cli", "trex", "0.1.0"},
	})
	if err != nil {
		return Client{}, err
	}

	var msg response
	err = wsjson.Read(ctx, control, &msg)
	if err != nil {
		return Client{}, err
	}

	if msg.Type == "welcome" {
		log.Println("connected!")
	}

	return c, nil
}

func dialWS(ctx context.Context, hc *http.Client, path, subprotocol string) (*websocket.Conn, error) {
	conn, _, err := websocket.Dial(ctx, "ws://localhost"+path,
		&websocket.DialOptions{
			HTTPClient:   hc,
			Subprotocols: []string{subprotocol},
		},
	)
	return conn, err
}

func (c *Client) Call(ctx context.Context, method string, payload any, out any) error {
	id := strconv.FormatUint(c.nextID.Add(1), 10)
	if err := wsjson.Write(ctx, c.control, request{
		Type:    "request",
		ID:      id,
		Method:  method,
		Payload: payload,
	}); err != nil {
		return err
	}

	for {
		var msg response
		if err := wsjson.Read(ctx, c.control, &msg); err != nil {
			return err
		}
		if msg.Type == "response" && msg.ID == id {
			if msg.Error != nil {
				return msg.Error
			}
			if out == nil {
				return nil
			}
			return json.Unmarshal(msg.Payload, out)
		}
	}
}

func (c *Client) DataConnect(ctx context.Context, p dataConnectParams) (dataConnectResult, error) {
	var res dataConnectResult
	err := c.Call(ctx, "data.connect", p, &res)
	return res, err
}

type dataStream struct {
	conn     *websocket.Conn
	token    []byte
	nonce    uint64
	received int64
}

func (c *Client) OpenStream(ctx context.Context, ticket, subprotocol string) (*dataStream, error) {
	raw, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil {
		return nil, fmt.Errorf("ticket: %w", err)
	}
	if len(raw) != 16 {
		return nil, fmt.Errorf("ticket: %d bytes, want 16", len(raw))
	}

	conn, err := dialWS(ctx, c.httpClient, "/api/data", subprotocol)
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(64 * 1024) // stream chunks go up to 64 KiB

	hello := make([]byte, 17)
	hello[0] = 0x01
	copy(hello[1:], raw)
	if err := conn.Write(ctx, websocket.MessageBinary, hello); err != nil {
		conn.CloseNow()
		return nil, fmt.Errorf("hello: %w", err)
	}

	typ, msg, err := conn.Read(ctx)
	if err != nil {
		conn.CloseNow()
		return nil, fmt.Errorf("welcome: %w", err)
	}
	if typ != websocket.MessageBinary {
		conn.CloseNow()
		return nil, fmt.Errorf("welcome: got a %v message", typ)
	}
	if len(msg) == 2 && msg[0] == 0x82 {
		conn.CloseNow()
		return nil, fmt.Errorf("welcome: rejected: %s", rejectReason(msg[1]))
	}
	if len(msg) != 32 || msg[0] != 0x81 {
		conn.CloseNow()
		return nil, fmt.Errorf("welcome: unexpected message %x", msg)
	}

	return &dataStream{
		conn:  conn,
		token: append([]byte(nil), msg[1:17]...),
		nonce: binary.LittleEndian.Uint64(msg[24:32]),
	}, nil
}

func (s *dataStream) Next(ctx context.Context) ([]byte, error) {
	typ, msg, err := s.conn.Read(ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageBinary {
		return nil, fmt.Errorf("stream: got a %v message", typ)
	}
	s.received += int64(len(msg))
	return msg, nil
}

func (s *dataStream) Close() error {
	return s.conn.Close(websocket.StatusNormalClosure, "")
}

func rejectReason(r byte) string {
	switch r {
	case 0x01:
		return "ticket or token unknown, expired, used, or issued to someone else"
	case 0x02:
		return "already connected to this block's data source"
	case 0x03:
		return "stream not available"
	case 0x04:
		return "connection limit reached"
	case 0x05:
		return "malformed handshake"
	case 0x06:
		return "server error"
	case 0x07:
		return "ticket was issued for a different subprotocol"
	}
	return fmt.Sprintf("unknown reason 0x%02x", r)
}

func (c *Client) Run(ctx context.Context) error {
	var boot sessionBootstrapResult
	err := c.Call(ctx, "session.bootstrap", sessionBootstrapParams{
		EventScope: "session",
		DataTickets: []dataTicketRequest{{
			CreatorName: "com.superlogical.terminal",
			DataRefID:   "terminal",
			Subprotocol: "rex.data.terminal.v1",
		}},
	}, &boot)
	if err != nil {
		return fmt.Errorf("session.bootstrap: %w", err)
	}

	log.Println("client:", boot.ClientID, "sessions:", boot.AttachAll.Sessions)
	if boot.SelectedSession == nil {
		return fmt.Errorf("session.bootstrap: no session attached")
	}
	log.Println("attached:", boot.SelectedSession.Session.Label)

	for _, t := range boot.DataTickets {
		log.Println("ticket:", t.BlockID, t.DataRefID, t.Ticket, t.ExpiresInMs)
	}

	view := boot.SelectedSession.View
	active := view.activeBlockID()
	if active == "" {
		return fmt.Errorf("session.bootstrap: no active block")
	}

	ticket := ""
	for _, t := range boot.DataTickets {
		if t.BlockID == active {
			ticket = t.Ticket
			break
		}
	}
	if ticket == "" {
		res, err := c.DataConnect(ctx, dataConnectParams{
			SessionID:   boot.SelectedSession.Session.SessionID,
			BlockID:     active,
			DataRefID:   "terminal",
			Subprotocol: "rex.data.terminal.v1",
		})
		if err != nil {
			return fmt.Errorf("data.connect: %w", err)
		}
		ticket = res.Ticket
	}

	// put term in raw state
	fd := int(os.Stdin.Fd())
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	defer term.Restore(fd, oldState)

	stream, err := c.OpenStream(ctx, ticket, "rex.data.terminal.v1")
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()

	k := make([]byte, 256)
	// log.Printf("streaming block %s, nonce %d", active, stream.nonce)
	for {
		n, err := os.Stdin.Read(k)
		if err != nil {
			return err
		}
		if n > 1 {
			if k[0] == 0x1c {
				break
			}
		}
		fmt.Printf("%q\n", k)

		c.Call(ctx, "com.superlogical.terminal.write", writeParams{
			SessionID: boot.SelectedSession.Session.SessionID,
			BlockID:   active,
			Args:      map[string]string{"data": string(k[:n])},
		}, nil)

		// b, err := stream.Next(ctx)
		// if err != nil {
		// 	if ctx.Err() != nil {
		// 		return nil
		// 	}
		// 	return err
		// }
		// if len(b) > 40 {
		// 	b = b[:40]
		// }

		// log.Printf("stream: %q", b)
	}

	return nil
}

func (view *sessionView) activeBlockID() string {
	for _, w := range view.Windows {
		if w.WindowID == view.ActiveWindowID {
			return w.FocusedBlockID
		}
	}
	// TODO: can nothing be active ?
	return ""
}
