package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"golang.org/x/term"
)

const (
	// Reset terminal modes (scroll region, mouse, bracketed paste, alt screen,
	// cursor visibility, SGR) without clearing the user's shell history on exit.
	resetTerminalModes = "\x1b[r\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[?1049l\x1b[?25h\x1b[0m"
	clearScreenSeq     = resetTerminalModes + "\x1b[2J\x1b[3J\x1b[H"
	enableLocalInput   = "\x1b[>1u\x1b[?2004h"
	disableLocalInput  = "\x1b[<u" + resetTerminalModes
	rpcTimeout         = 10 * time.Second
	maxFormatBytes     = 983040
)

type Client struct {
	endpoint   string
	baseWSURL  string
	account    string
	httpClient *http.Client
	control    *websocket.Conn
	nextID     atomic.Uint64

	writeMu    sync.Mutex
	pendingMu  sync.Mutex
	pending    map[string]chan response
	readErr    error
	events     chan eventEnvelope
	done       chan struct{}
	loopCancel context.CancelFunc
	closeOnce  sync.Once
}

type clientInfo struct {
	Kind     string `json:"kind"`
	Platform string `json:"platform,omitempty"`
	Name     string `json:"name"`
	Version  string `json:"version"`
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

type eventEnvelope struct {
	Seq     int64
	Payload json.RawMessage
}

type serverEvent struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

type sessionEventPayload struct {
	SessionID string      `json:"session_id"`
	Event     serverEvent `json:"event"`
}

type sessionDestroyedPayload struct {
	SessionID string `json:"session_id"`
}

type sessionViewChangedPayload struct {
	Revision int `json:"revision"`
}

type blockOwnerChangedPayload struct {
	BlockID string `json:"block_id"`
	Owner   string `json:"owner"`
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
	WindowID       string         `json:"window_id"`
	Label          string         `json:"label"`
	FocusedBlockID string         `json:"focused_block_id"`
	Layers         []sessionLayer `json:"layers"`
}

type sessionLayer struct {
	LayerID string         `json:"layer_id"`
	Kind    string         `json:"kind"`
	Blocks  []sessionBlock `json:"blocks"`
}

type sessionBlock struct {
	BlockID     string `json:"block_id"`
	Label       string `json:"label"`
	CreatorName string `json:"creator_name"`
	Owner       string `json:"owner"`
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

type sessionAttachParams struct {
	SessionID string `json:"session_id"`
}

type sessionAttachResult struct {
	View sessionView `json:"view"`
}

type sessionViewParams struct {
	SessionID string `json:"session_id"`
}

type focusWindowParams struct {
	SessionID string `json:"session_id"`
	WindowID  string `json:"window_id"`
}

type ownBlockParams struct {
	SessionID string   `json:"session_id"`
	BlockIDs  []string `json:"block_ids"`
	Mode      string   `json:"mode"`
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

type blockCallParams struct {
	SessionID string `json:"session_id"`
	BlockID   string `json:"block_id"`
	Args      any    `json:"args"`
}

type blockEventPayload struct {
	Type    string `json:"type"`
	Payload any    `json:"payload,omitempty"`
}

type blockEventParams struct {
	SessionID string            `json:"session_id"`
	BlockID   string            `json:"block_id"`
	Event     blockEventPayload `json:"event"`
}

type terminalFormatResult struct {
	Content string `json:"content"`
	ID      int64  `json:"id"`
	Total   int    `json:"total"`
	EOF     bool   `json:"eof"`
}

type blobReadResult struct {
	ID    int64  `json:"id"`
	Data  string `json:"data"`
	Total int    `json:"total"`
	EOF   bool   `json:"eof"`
}

func (c *Client) readLoop(ctx context.Context) {
	defer close(c.done)

	for {
		var msg response
		if err := wsjson.Read(ctx, c.control, &msg); err != nil {
			c.pendingMu.Lock()
			c.readErr = err
			for id, ch := range c.pending {
				close(ch)
				delete(c.pending, id)
			}
			c.pendingMu.Unlock()
			return
		}

		switch msg.Type {
		case "response":
			c.pendingMu.Lock()
			ch, ok := c.pending[msg.ID]
			if ok {
				delete(c.pending, msg.ID)
			}
			c.pendingMu.Unlock()
			if ok {
				ch <- msg
			}
		case "event":
			select {
			case c.events <- eventEnvelope{Seq: msg.Seq, Payload: msg.Payload}:
			default:
			}
		}
	}
}

func (c *Client) connErr() error {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	if c.readErr != nil {
		return c.readErr
	}
	return errors.New("control connection closed")
}

func (c *Client) Close() {
	c.closeOnce.Do(func() {
		c.loopCancel()
		if err := c.control.Close(websocket.StatusNormalClosure, ""); err != nil {
			_ = c.control.CloseNow()
		}
	})
}

func (c *Client) Call(ctx context.Context, method string, payload any, out any) error {
	id := strconv.FormatUint(c.nextID.Add(1), 10)
	ch := make(chan response, 1)

	c.pendingMu.Lock()
	select {
	case <-c.done:
		err := c.readErr
		c.pendingMu.Unlock()
		if err != nil {
			return err
		}
		return errors.New("control connection closed")
	default:
		c.pending[id] = ch
	}
	c.pendingMu.Unlock()

	defer func() {
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
	}()

	c.writeMu.Lock()
	err := wsjson.Write(ctx, c.control, request{
		Type:    "request",
		ID:      id,
		Method:  method,
		Payload: payload,
	})
	c.writeMu.Unlock()
	if err != nil {
		return err
	}

	select {
	case msg, ok := <-ch:
		if !ok {
			return c.connErr()
		}
		if msg.Error != nil {
			return msg.Error
		}
		if out == nil {
			return nil
		}
		return json.Unmarshal(msg.Payload, out)
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return c.connErr()
	}
}

func (c *Client) DataConnect(ctx context.Context, p dataConnectParams) (dataConnectResult, error) {
	var res dataConnectResult
	err := c.Call(ctx, "data.connect", p, &res)
	return res, err
}

func (c *Client) SessionView(ctx context.Context, sessionID string) (sessionView, error) {
	var view sessionView
	err := c.Call(ctx, "session.view", sessionViewParams{SessionID: sessionID}, &view)
	return view, err
}

func (c *Client) FocusWindow(ctx context.Context, sessionID, windowID string) error {
	return c.Call(ctx, "session.focus_window", focusWindowParams{
		SessionID: sessionID,
		WindowID:  windowID,
	}, nil)
}

func (c *Client) OwnBlock(ctx context.Context, sessionID, blockID string) error {
	return c.Call(ctx, "session.own_block", ownBlockParams{
		SessionID: sessionID,
		BlockIDs:  []string{blockID},
		Mode:      "take",
	}, nil)
}

func (c *Client) BlockEvent(ctx context.Context, sessionID, blockID, eventType string, payload any) error {
	return c.Call(ctx, "block.event", blockEventParams{
		SessionID: sessionID,
		BlockID:   blockID,
		Event: blockEventPayload{
			Type:    eventType,
			Payload: payload,
		},
	}, nil)
}

func (c *Client) TerminalResize(ctx context.Context, sessionID, blockID string, cols, rows int) error {
	if cols < 1 || rows < 1 {
		return nil
	}
	return c.Call(ctx, "com.superlogical.terminal.resize", blockCallParams{
		SessionID: sessionID,
		BlockID:   blockID,
		Args: map[string]int{
			"columns": cols,
			"rows":    rows,
		},
	}, nil)
}

func matchSession(sessions []sessionRef, selector string) (sessionRef, bool) {
	for _, s := range sessions {
		if s.SessionID == selector || s.Label == selector {
			return s, true
		}
	}
	for _, s := range sessions {
		if strings.HasSuffix(s.SessionID, selector) {
			return s, true
		}
	}
	return sessionRef{}, false
}

func (c *Client) Run(ctx context.Context, sessionSelector string) error {
	bootCtx, bootCancel := context.WithTimeout(ctx, rpcTimeout)
	var boot sessionBootstrapResult
	bootParams := sessionBootstrapParams{
		EventScope: "session",
		DataTickets: []dataTicketRequest{{
			CreatorName: "com.superlogical.terminal",
			DataRefID:   "terminal",
			Subprotocol: terminalSubprotocol,
		}},
	}
	if strings.HasPrefix(sessionSelector, "session:") {
		bootParams.PreferredSessionID = sessionSelector
	}
	err := c.Call(bootCtx, "session.bootstrap", bootParams, &boot)
	bootCancel()
	if err != nil {
		return fmt.Errorf("session.bootstrap: %w", err)
	}

	var sessionID string
	var view sessionView

	if sessionSelector != "" {
		if boot.SelectedSession != nil &&
			(boot.SelectedSession.Session.SessionID == sessionSelector ||
				boot.SelectedSession.Session.Label == sessionSelector ||
				strings.HasSuffix(boot.SelectedSession.Session.SessionID, sessionSelector)) {
			sessionID = boot.SelectedSession.Session.SessionID
			view = boot.SelectedSession.View
		} else {
			ref, ok := matchSession(boot.AttachAll.Sessions, sessionSelector)
			if !ok {
				var names []string
				for _, s := range boot.AttachAll.Sessions {
					names = append(names, s.Label)
				}
				return fmt.Errorf("session %q not found (available: %s)", sessionSelector, strings.Join(names, ", "))
			}
			attachCtx, attachCancel := context.WithTimeout(ctx, rpcTimeout)
			var attached sessionAttachResult
			err := c.Call(attachCtx, "session.attach", sessionAttachParams{SessionID: ref.SessionID}, &attached)
			attachCancel()
			if err != nil {
				return fmt.Errorf("session.attach: %w", err)
			}
			sessionID = ref.SessionID
			view = attached.View
		}
	} else {
		if boot.SelectedSession == nil {
			return errors.New("no sessions available on server")
		}
		sessionID = boot.SelectedSession.Session.SessionID
		view = boot.SelectedSession.View
	}

	initialBlock := view.activeBlockID()
	if initialBlock == "" {
		return errors.New("attached session has no active block")
	}

	tickets := make(map[string]string, len(boot.DataTickets))
	for _, t := range boot.DataTickets {
		if t.SessionID == sessionID && t.DataRefID == "terminal" {
			tickets[t.BlockID] = t.Ticket
		}
	}

	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return errors.New("stdin is not a terminal")
	}
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		return fmt.Errorf("raw mode: %w", err)
	}
	_, _ = os.Stdout.WriteString(enableLocalInput)
	defer func() {
		_, _ = os.Stdout.WriteString(disableLocalInput)
		_ = term.Restore(fd, oldState)
	}()

	winchCh := make(chan os.Signal, 4)
	signal.Notify(winchCh, syscall.SIGWINCH)
	defer signal.Stop(winchCh)

	type streamClosedMsg struct {
		blockID string
		err     error
	}
	type blockStream struct {
		blockID string
		stream  *dataStream
		filter  *streamFilter
		cancel  context.CancelFunc
		closing atomic.Bool
		active  atomic.Bool
		done    chan struct{}
	}

	streamClosedCh := make(chan streamClosedMsg, 16)
	var stdoutMu sync.Mutex

	clientID := boot.ClientID
	streams := make(map[string]*blockStream)
	owned := make(map[string]bool)
	lastResized := make(map[string][2]int)
	var activeBlockID string

	closeBlockStream := func(bs *blockStream) {
		bs.active.Store(false)
		bs.closing.Store(true)
		timer := time.AfterFunc(500*time.Millisecond, func() {
			bs.cancel()
			_ = bs.stream.CloseNow()
		})
		_ = bs.stream.Close()
		bs.cancel()
		<-bs.done
		timer.Stop()
	}

	closeAllStreams := func() {
		for id, bs := range streams {
			closeBlockStream(bs)
			delete(streams, id)
		}
	}
	defer closeAllStreams()

	pruneStreams := func() {
		for id, bs := range streams {
			if !view.hasBlock(id) {
				closeBlockStream(bs)
				delete(streams, id)
				delete(owned, id)
				delete(lastResized, id)
			}
		}
	}

	ensureStream := func(attachCtx context.Context, blockID string) (*blockStream, error) {
		if bs, ok := streams[blockID]; ok {
			return bs, nil
		}

		ticket := tickets[blockID]
		delete(tickets, blockID)
		if ticket == "" {
			res, err := c.DataConnect(attachCtx, dataConnectParams{
				SessionID:   sessionID,
				BlockID:     blockID,
				DataRefID:   "terminal",
				Subprotocol: terminalSubprotocol,
			})
			if err != nil {
				return nil, fmt.Errorf("data.connect: %w", err)
			}
			ticket = res.Ticket
		}

		stream, err := c.OpenStream(attachCtx, ticket, terminalSubprotocol)
		if err != nil {
			return nil, fmt.Errorf("open stream: %w", err)
		}

		// Consume the initial binary GHOSTSNP snapshot up to the first rex1 APC.
		filter := newStreamFilter(stream.nonce)
		for {
			chunk, err := stream.Next(attachCtx)
			if err != nil {
				_ = stream.CloseNow()
				return nil, fmt.Errorf("stream init: %w", err)
			}
			if _, ready := filter.Feed(chunk); ready {
				break
			}
		}

		sCtx, sCancel := context.WithCancel(ctx)
		bs := &blockStream{
			blockID: blockID,
			stream:  stream,
			filter:  filter,
			cancel:  sCancel,
			done:    make(chan struct{}),
		}
		streams[blockID] = bs

		go func(bs *blockStream, sCtx context.Context) {
			defer close(bs.done)
			for {
				chunk, err := bs.stream.Next(sCtx)
				if err != nil {
					if !bs.closing.Load() && sCtx.Err() == nil {
						select {
						case streamClosedCh <- streamClosedMsg{blockID: bs.blockID, err: err}:
						default:
						}
					}
					return
				}
				// Always advance filter state even when inactive so APC / mode
				// boundaries stay synced, but only write to stdout while active.
				out, _ := bs.filter.Feed(chunk)
				if len(out) > 0 && bs.active.Load() {
					stdoutMu.Lock()
					if bs.active.Load() {
						_, _ = os.Stdout.Write(out)
					}
					stdoutMu.Unlock()
				}
			}
		}(bs, sCtx)

		return bs, nil
	}

	attachBlock := func(blockID, focusWindowID string) error {
		// Silence the previously active stream immediately so no old bytes race
		// with the new viewport redraw.
		prev := streams[activeBlockID]
		if prev != nil {
			stdoutMu.Lock()
			prev.active.Store(false)
			stdoutMu.Unlock()
		}
		switched := false
		defer func() {
			if !switched && prev != nil {
				stdoutMu.Lock()
				prev.active.Store(true)
				stdoutMu.Unlock()
			}
		}()

		attachCtx, cancel := context.WithTimeout(ctx, rpcTimeout)
		defer cancel()

		cols, rows, sizeErr := term.GetSize(fd)
		if sizeErr != nil {
			cols, rows = 80, 24
		}

		needOwn := !owned[blockID] && (clientID == "" || view.blockOwner(blockID) != clientID)
		needResize := sizeErr == nil && lastResized[blockID] != [2]int{cols, rows}

		var (
			wg        sync.WaitGroup
			bs        *blockStream
			streamErr error
			vtContent string
			formatErr error
			focusErr  error
			didOwn    bool
			didResize bool
		)

		if focusWindowID != "" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				focusErr = c.FocusWindow(attachCtx, sessionID, focusWindowID)
			}()
		}

		if existing, ok := streams[blockID]; ok {
			bs = existing
		} else {
			wg.Add(1)
			go func() {
				defer wg.Done()
				bs, streamErr = ensureStream(attachCtx, blockID)
			}()
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			if needOwn {
				if c.OwnBlock(attachCtx, sessionID, blockID) == nil {
					didOwn = true
				}
			}
			if needResize {
				if c.TerminalResize(attachCtx, sessionID, blockID, cols, rows) == nil {
					didResize = true
				}
			}
			vtContent, formatErr = c.TerminalFormatVT(attachCtx, sessionID, blockID)
		}()

		wg.Wait()

		if didOwn {
			owned[blockID] = true
		}
		if didResize {
			lastResized[blockID] = [2]int{cols, rows}
		}

		if focusErr != nil {
			return focusErr
		}
		if streamErr != nil {
			return streamErr
		}
		if formatErr != nil {
			return fmt.Errorf("terminal.format: %w", formatErr)
		}

		stdoutMu.Lock()
		_, _ = os.Stdout.WriteString(clearScreenSeq)
		if vtContent != "" {
			_, _ = os.Stdout.WriteString(vtContent)
		}
		_, _ = os.Stdout.WriteString("\x1b[?2004h")
		bs.active.Store(true)
		stdoutMu.Unlock()

		switched = true
		activeBlockID = blockID
		return nil
	}

	if err := attachBlock(initialBlock, ""); err != nil {
		return err
	}

	inCh := make(chan inputEvent, 64)
	inErrCh := make(chan error, 1)
	go func() {
		var parser inputParser
		buf := make([]byte, 4096)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				for _, ev := range parser.Parse(buf[:n]) {
					select {
					case inCh <- ev:
					case <-ctx.Done():
						return
					}
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					select {
					case inErrCh <- err:
					default:
					}
				}
				return
			}
		}
	}()

	refreshView := func() error {
		vCtx, cancel := context.WithTimeout(ctx, rpcTimeout)
		newView, err := c.SessionView(vCtx, sessionID)
		cancel()
		if err != nil {
			return err
		}
		if newView.Revision < view.Revision {
			return nil
		}
		view = newView
		pruneStreams()
		nextBlock := view.activeBlockID()
		if nextBlock == "" {
			return nil
		}
		if nextBlock != activeBlockID {
			return attachBlock(nextBlock, "")
		}
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			return nil

		case <-c.done:
			return c.connErr()

		case err := <-inErrCh:
			return err

		case <-winchCh:
			if activeBlockID != "" {
				if cols, rows, err := term.GetSize(fd); err == nil {
					rCtx, cancel := context.WithTimeout(ctx, rpcTimeout)
					if c.TerminalResize(rCtx, sessionID, activeBlockID, cols, rows) == nil {
						lastResized[activeBlockID] = [2]int{cols, rows}
					}
					cancel()
				}
			}

		case closed := <-streamClosedCh:
			if bs, ok := streams[closed.blockID]; ok {
				bs.cancel()
				delete(streams, closed.blockID)
			}
			if closed.blockID != activeBlockID {
				continue
			}
			// Re-sync with session view: either the block/window closed and
			// another became active, or the stream dropped and needs re-attaching.
			prevBlock := activeBlockID
			if err := refreshView(); err != nil {
				return err
			}
			if view.activeBlockID() == "" {
				return nil
			}
			if activeBlockID == prevBlock {
				if err := attachBlock(activeBlockID, ""); err != nil {
					return err
				}
			}

		case env := <-c.events:
			var top serverEvent
			if err := json.Unmarshal(env.Payload, &top); err != nil {
				continue
			}
			switch top.Type {
			case "session_destroyed":
				var p sessionDestroyedPayload
				if json.Unmarshal(top.Payload, &p) == nil && p.SessionID == sessionID {
					return nil
				}
			case "session_event":
				var sp sessionEventPayload
				if json.Unmarshal(top.Payload, &sp) != nil || sp.SessionID != sessionID {
					continue
				}
				switch sp.Event.Type {
				case "block_owner_changed":
					var p blockOwnerChangedPayload
					if json.Unmarshal(sp.Event.Payload, &p) == nil && p.BlockID != "" && p.Owner != clientID {
						delete(owned, p.BlockID)
						delete(lastResized, p.BlockID)
					}
				case "session_view_changed":
					var p sessionViewChangedPayload
					if json.Unmarshal(sp.Event.Payload, &p) == nil && p.Revision <= view.Revision {
						continue
					}
					if err := refreshView(); err != nil {
						return err
					}
				case "active_window_changed", "window_created", "window_closed":
					if err := refreshView(); err != nil {
						return err
					}
				}
			}

		case ev := <-inCh:
			switch ev.kind {
			case inputDetach:
				return nil

			case inputSwitchTab:
				if ev.tabIndex < 0 || ev.tabIndex >= len(view.Windows) {
					continue
				}
				targetWin := view.Windows[ev.tabIndex]
				if targetWin.WindowID == view.ActiveWindowID {
					continue
				}
				nextBlock := targetWin.activeBlockID()
				if nextBlock == "" {
					continue
				}
				err := attachBlock(nextBlock, targetWin.WindowID)
				if err != nil {
					// Window list may be stale; refresh and retry once.
					if rErr := refreshView(); rErr != nil {
						return rErr
					}
					if ev.tabIndex < len(view.Windows) && view.Windows[ev.tabIndex].WindowID != view.ActiveWindowID {
						targetWin = view.Windows[ev.tabIndex]
						if nb := targetWin.activeBlockID(); nb != "" {
							if err := attachBlock(nb, targetWin.WindowID); err != nil {
								return err
							}
							view.ActiveWindowID = targetWin.WindowID
						}
					}
					continue
				}
				view.ActiveWindowID = targetWin.WindowID

			case inputKey, inputPaste, inputFocus:
				if activeBlockID == "" {
					continue
				}
				var evType string
				var payload any
				switch ev.kind {
				case inputKey:
					evType = "key"
					payload = ev.key
				case inputPaste:
					evType = "paste"
					payload = map[string]string{"text": ev.text}
				case inputFocus:
					evType = "focus"
					action := "out"
					if ev.focusIn {
						action = "in"
					}
					payload = map[string]string{"action": action}
				}
				wCtx, cancel := context.WithTimeout(ctx, rpcTimeout)
				err := c.BlockEvent(wCtx, sessionID, activeBlockID, evType, payload)
				cancel()
				if err != nil {
					var apiErr *APIError
					if errors.As(err, &apiErr) && apiErr.Code == "not_found" {
						// Block may have just closed; let view refresh handle it.
						if rErr := refreshView(); rErr != nil {
							return rErr
						}
						continue
					}
					return err
				}
			}
		}
	}
}

func (w *sessionWindow) activeBlockID() string {
	if w.FocusedBlockID != "" {
		return w.FocusedBlockID
	}
	for _, l := range w.Layers {
		for _, b := range l.Blocks {
			if b.CreatorName == "com.superlogical.terminal" && b.BlockID != "" {
				return b.BlockID
			}
		}
	}
	for _, l := range w.Layers {
		for _, b := range l.Blocks {
			if b.BlockID != "" {
				return b.BlockID
			}
		}
	}
	return ""
}

func (view *sessionView) activeBlockID() string {
	for i := range view.Windows {
		if view.Windows[i].WindowID == view.ActiveWindowID {
			return view.Windows[i].activeBlockID()
		}
	}
	if len(view.Windows) > 0 {
		return view.Windows[0].activeBlockID()
	}
	return ""
}

func (view *sessionView) blockOwner(blockID string) string {
	for _, w := range view.Windows {
		for _, l := range w.Layers {
			for _, b := range l.Blocks {
				if b.BlockID == blockID {
					return b.Owner
				}
			}
		}
	}
	return ""
}

func (view *sessionView) hasBlock(blockID string) bool {
	for _, w := range view.Windows {
		if w.FocusedBlockID == blockID {
			return true
		}
		for _, l := range w.Layers {
			for _, b := range l.Blocks {
				if b.BlockID == blockID {
					return true
				}
			}
		}
	}
	return false
}
