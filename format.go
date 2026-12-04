package main

import (
	"context"
	"strings"
)

// TerminalFormatVT fetches the full VT representation (screen + scrollback) of
// a terminal block, paginating with blob_read if the output exceeds 960 KiB.
func (c *Client) TerminalFormatVT(ctx context.Context, sessionID, blockID string) (string, error) {
	var res terminalFormatResult
	err := c.Call(ctx, "com.superlogical.terminal.format", blockCallParams{
		SessionID: sessionID,
		BlockID:   blockID,
		Args: map[string]any{
			"format":                 "vt",
			"extra_cursor":           true,
			"extra_style":            true,
			"extra_modes":            true,
			"extra_scrolling_region": true,
			"max_bytes":              maxFormatBytes,
		},
	}, &res)
	if err != nil {
		return "", err
	}

	if res.ID == 0 || res.EOF {
		return res.Content, nil
	}

	var sb strings.Builder
	sb.WriteString(res.Content)
	offset := len(res.Content)
	for {
		var chunk blobReadResult
		err := c.Call(ctx, "com.superlogical.terminal.blob_read", blockCallParams{
			SessionID: sessionID,
			BlockID:   blockID,
			Args: map[string]any{
				"id":        res.ID,
				"offset":    offset,
				"max_bytes": maxFormatBytes,
			},
		}, &chunk)
		if err != nil {
			return "", err
		}
		sb.WriteString(chunk.Data)
		offset += len(chunk.Data)
		if chunk.EOF || len(chunk.Data) == 0 {
			break
		}
	}
	return sb.String(), nil
}
