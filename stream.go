package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strconv"

	"github.com/coder/websocket"
)

var stTerminator = []byte{0x1b, '\\'}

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

	conn, err := dialWS(ctx, c.httpClient, c.baseWSURL, "/api/data", subprotocol, c.account)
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

func (s *dataStream) CloseNow() error {
	return s.conn.CloseNow()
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

type filterState int

const (
	filterWaitSnapshot filterState = iota
	filterInAPC
	filterLive
)

// streamFilter skips the initial binary GHOSTSNP snapshot up to the first
// rex1;<nonce>; APC control sequence, strips all subsequent
// ESC _ rex1;<nonce>;... ESC \ APC messages, and strips remote keyboard-mode
// CSI sequences so trex manages the local terminal's keyboard protocol cleanly.
type streamFilter struct {
	prefix       []byte
	state        filterState
	snapshotDone bool
	carry        []byte
	kbdCarry     []byte
}

func newStreamFilter(nonce uint64) *streamFilter {
	return &streamFilter{
		prefix: []byte("\x1b_rex1;" + strconv.FormatUint(nonce, 10) + ";"),
		state:  filterWaitSnapshot,
	}
}

func (f *streamFilter) Feed(chunk []byte) ([]byte, bool) {
	live, ready := f.feedAPC(chunk)
	if len(live) == 0 {
		return nil, ready
	}
	return f.stripRemoteKeyboardModes(live), ready
}

func (f *streamFilter) feedAPC(chunk []byte) ([]byte, bool) {
	if len(chunk) == 0 {
		return nil, f.snapshotDone
	}

	var buf []byte
	if len(f.carry) > 0 {
		buf = make([]byte, len(f.carry)+len(chunk))
		copy(buf, f.carry)
		copy(buf[len(f.carry):], chunk)
		f.carry = nil
	} else {
		buf = chunk
	}

	var out []byte
	for len(buf) > 0 {
		switch f.state {
		case filterWaitSnapshot:
			idx := bytes.Index(buf, f.prefix)
			if idx >= 0 {
				buf = buf[idx+len(f.prefix):]
				f.state = filterInAPC
				f.snapshotDone = true
				continue
			}
			keep := len(f.prefix) - 1
			if len(buf) > keep {
				buf = buf[len(buf)-keep:]
			}
			f.carry = append([]byte(nil), buf...)
			return out, f.snapshotDone

		case filterInAPC:
			idx := bytes.Index(buf, stTerminator)
			if idx >= 0 {
				buf = buf[idx+len(stTerminator):]
				f.state = filterLive
				continue
			}
			if buf[len(buf)-1] == 0x1b {
				f.carry = []byte{0x1b}
			}
			return out, f.snapshotDone

		case filterLive:
			idx := bytes.Index(buf, f.prefix)
			if idx >= 0 {
				if idx > 0 {
					out = append(out, buf[:idx]...)
				}
				buf = buf[idx+len(f.prefix):]
				f.state = filterInAPC
				continue
			}
			partial := trailingPrefixLen(buf, f.prefix)
			emit := len(buf) - partial
			if emit > 0 {
				out = append(out, buf[:emit]...)
			}
			if partial > 0 {
				f.carry = append([]byte(nil), buf[emit:]...)
			}
			return out, f.snapshotDone
		}
	}

	return out, f.snapshotDone
}

// stripRemoteKeyboardModes removes Kitty keyboard protocol push/pop/set/query
// sequences (CSI >...u, CSI <...u, CSI =...u, CSI ?u) and xterm modifyOtherKeys
// sequences (CSI >4m, CSI >4;...m) emitted by remote programs.
func (f *streamFilter) stripRemoteKeyboardModes(chunk []byte) []byte {
	var buf []byte
	if len(f.kbdCarry) > 0 {
		buf = make([]byte, len(f.kbdCarry)+len(chunk))
		copy(buf, f.kbdCarry)
		copy(buf[len(f.kbdCarry):], chunk)
		f.kbdCarry = nil
	} else {
		buf = chunk
	}

	out := make([]byte, 0, len(buf))
	for i := 0; i < len(buf); {
		idx := bytes.IndexByte(buf[i:], 0x1b)
		if idx < 0 {
			out = append(out, buf[i:]...)
			break
		}
		if idx > 0 {
			out = append(out, buf[i:i+idx]...)
			i += idx
		}

		rem := buf[i:]
		if len(rem) == 1 {
			f.kbdCarry = []byte{0x1b}
			break
		}
		if rem[1] != '[' {
			out = append(out, rem[0], rem[1])
			i += 2
			continue
		}
		if len(rem) == 2 {
			f.kbdCarry = []byte{0x1b, '['}
			break
		}

		// Only inspect CSIs starting with private prefix >, <, =, or ?.
		p0 := rem[2]
		if p0 != '>' && p0 != '<' && p0 != '=' && p0 != '?' {
			out = append(out, rem[0], rem[1], rem[2])
			i += 3
			continue
		}

		// Scan parameter bytes (0-9;) up to final byte (0x40..0x7e).
		end := -1
		invalid := false
		limit := len(rem)
		if limit > 32 {
			limit = 32
		}
		for j := 3; j < limit; j++ {
			b := rem[j]
			if b >= 0x40 && b <= 0x7e {
				end = j
				break
			}
			if (b < '0' || b > '9') && b != ';' {
				invalid = true
				break
			}
		}

		if invalid {
			out = append(out, rem[0], rem[1], rem[2])
			i += 3
			continue
		}
		if end < 0 {
			if len(rem) < 32 {
				f.kbdCarry = append([]byte(nil), rem...)
				break
			}
			// Too long to be a keyboard mode CSI; flush prefix.
			out = append(out, rem[0], rem[1], rem[2])
			i += 3
			continue
		}

		seq := rem[:end+1]
		if !isRemoteKeyboardModeCSI(seq) {
			out = append(out, seq...)
		}
		i += end + 1
	}

	return out
}

func isRemoteKeyboardModeCSI(seq []byte) bool {
	if len(seq) < 4 || seq[0] != 0x1b || seq[1] != '[' {
		return false
	}
	p0 := seq[2]
	final := seq[len(seq)-1]
	params := seq[3 : len(seq)-1]

	switch final {
	case 'u':
		if p0 == '>' || p0 == '<' || p0 == '=' {
			return true
		}
		if p0 == '?' && len(params) == 0 {
			return true
		}
	case 'm':
		if p0 == '>' && (bytes.Equal(params, []byte("4")) || bytes.HasPrefix(params, []byte("4;"))) {
			return true
		}
	}
	return false
}

func trailingPrefixLen(buf, prefix []byte) int {
	maxLen := len(prefix) - 1
	if len(buf) < maxLen {
		maxLen = len(buf)
	}
	for n := maxLen; n > 0; n-- {
		if bytes.Equal(buf[len(buf)-n:], prefix[:n]) {
			return n
		}
	}
	return 0
}
