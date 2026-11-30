package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"sync/atomic"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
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

type sessionView struct {
	Session sessionRef      `json:"session"`
	View    json.RawMessage `json:"view"`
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
	SelectedSession  *sessionView      `json:"selected_session"`
	AttachedSessions []sessionView     `json:"attached_sessions"`
	DataTickets      []dataTicket      `json:"data_tickets"`
}

type dataConnectParams struct {
	SessionID   string `json:"session_id"`
	BlockID     string `json:"block_id"`
	DataRefID   string `json:"data_ref_id"`
	Subprotocol string `json:"subprotocol,omitempty"`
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

	return nil
}
