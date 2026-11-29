package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
)

type ServerInfo struct {
	Endpoint string `json:"endpoint"`
	API      int    `json:"api_revision"`
}

type Client struct {
	serverInfo ServerInfo
}

func ServerStatus() (ServerInfo, error) {
	out, err := exec.Command("rex", "server", "status", "--json").Output()
	if err != nil {
		return ServerInfo{}, err
	}
	res := ServerInfo{}
	_ = json.Unmarshal(out, &res)
	return res, nil
}

func NewClient(s ServerInfo) {
	s.Endpoint
}

func (client *Client) run() {
}

func main() {
	serverInfo, err := ServerStatus()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	client := NewClient(serverInfo)
}
