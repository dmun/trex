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
	"time"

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
	control *websocket.Conn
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
	Code    int    `json:"code"`
	Message string `json:"message"`
	Status  int    `json:"status"`
}

func (e *APIError) Error() string { return e.Message }

type Message struct {
	Type    string          `json:"type"`
	ID      string          `json:"id,omitempty"`
	Seq     int64           `json:"seq,omitempty"`
	Error   *APIError       `json:"error,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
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

func Dial(s serverInfo) (Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	u, _ := url.Parse(s.Endpoint)
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", u.Path)
	}}
	c := Client{
		serverInfo: s,
		httpClient: &http.Client{Transport: tr},
	}

	control, err := c.dialWS(ctx, "/api/control", "rex.control.v1")
	if err != nil {
		return Client{}, err
	}
	c.control = control

	data, err := c.dialWS(ctx, "/api/data", "rex.data.terminal.v1")
	defer data.CloseNow()

	err = wsjson.Write(ctx, control, hello{
		Type:        "hello",
		APIRevision: 21,
		Client:      clientInfo{"cli", "trex", "0.1.0"},
	})
	if err != nil {
		return Client{}, err
	}

	var msg Message
	err = wsjson.Read(ctx, control, &msg)
	if err != nil {
		return Client{}, err
	}

	if msg.Type == "welcome" {
		log.Println("connected!")
	}

	return c, nil
}

func (c *Client) dialWS(ctx context.Context, path, subprotocol string) (*websocket.Conn, error) {
	conn, _, err := websocket.Dial(ctx, "ws://localhost"+path,
		&websocket.DialOptions{
			HTTPClient:   c.httpClient,
			Subprotocols: []string{subprotocol},
		},
	)
	return conn, err
}

func (c *Client) Run() error {

	// control.Close(websocket.StatusNormalClosure, "")

	return nil
}
