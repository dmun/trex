package main

import (
	"bytes"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type inputKind int

const (
	inputKey inputKind = iota
	inputPaste
	inputFocus
	inputSwitchTab
	inputDetach
)

type keyEventPayload struct {
	Key                string `json:"key"`
	Mods               string `json:"mods"`
	ConsumedMods       string `json:"consumed_mods"`
	Text               string `json:"text"`
	UnshiftedCodepoint int    `json:"unshifted_codepoint"`
	Composing          bool   `json:"composing"`
	Action             string `json:"action"`
}

type inputEvent struct {
	kind     inputKind
	key      keyEventPayload
	text     string
	focusIn  bool
	tabIndex int
}

const (
	modShift    = 1 << 0
	modAlt      = 1 << 1
	modCtrl     = 1 << 2
	modSuper    = 1 << 3
	modCapsLock = 1 << 6
	modNumLock  = 1 << 7
)

var (
	bracketedPasteStart = []byte("\x1b[200~")
	bracketedPasteEnd   = []byte("\x1b[201~")
)

type inputParser struct {
	inPaste  bool
	pasteBuf bytes.Buffer
}

func digitToTabIndex(d byte) int {
	if d == '0' {
		return 9
	}
	return int(d - '1')
}

// formatMods formats a Kitty/xterm modifier bitmask in Rex's required order:
// shift, ctrl, alt, super, caps_lock, num_lock.
func formatMods(mask int) string {
	if mask == 0 {
		return ""
	}
	var parts []string
	if mask&modShift != 0 {
		parts = append(parts, "shift")
	}
	if mask&modCtrl != 0 {
		parts = append(parts, "ctrl")
	}
	if mask&modAlt != 0 {
		parts = append(parts, "alt")
	}
	if mask&modSuper != 0 {
		parts = append(parts, "super")
	}
	if mask&modCapsLock != 0 {
		parts = append(parts, "caps_lock")
	}
	if mask&modNumLock != 0 {
		parts = append(parts, "num_lock")
	}
	return strings.Join(parts, "+")
}

// Parse decodes raw terminal stdin bytes into Rex block events (key, paste, focus)
// and hardcoded local shortcuts (Alt+0..9 tab switching, Ctrl+\ detach).
func (p *inputParser) Parse(buf []byte) []inputEvent {
	if len(buf) == 0 {
		return nil
	}

	var events []inputEvent

	for i := 0; i < len(buf); {
		if p.inPaste {
			// Append chunk and check for bracketed paste end across chunk boundaries.
			p.pasteBuf.Write(buf[i:])
			all := p.pasteBuf.Bytes()
			if idx := bytes.Index(all, bracketedPasteEnd); idx >= 0 {
				text := string(all[:idx])
				rem := append([]byte(nil), all[idx+len(bracketedPasteEnd):]...)
				p.pasteBuf.Reset()
				p.inPaste = false
				events = append(events, inputEvent{
					kind: inputPaste,
					text: text,
				})
				if len(rem) > 0 {
					events = append(events, p.Parse(rem)...)
				}
			}
			return events
		}

		if bytes.HasPrefix(buf[i:], bracketedPasteStart) {
			p.inPaste = true
			p.pasteBuf.Reset()
			i += len(bracketedPasteStart)
			continue
		}

		b := buf[i]

		if b == 0x1b {
			consumed, ev, hasEv := parseEscapeSequence(buf[i:])
			if hasEv {
				events = append(events, ev)
			}
			i += consumed
			continue
		}

		if b == 0x1c {
			events = append(events, inputEvent{kind: inputDetach})
			i++
			continue
		}

		if b < 0x20 || b == 0x7f {
			events = append(events, inputEvent{
				kind: inputKey,
				key:  controlByteKeyEvent(b, 0),
			})
			i++
			continue
		}

		r, size := utf8.DecodeRune(buf[i:])
		events = append(events, inputEvent{
			kind: inputKey,
			key:  runeKeyEvent(r, 0, "press"),
		})
		i += size
	}

	return events
}

func parseEscapeSequence(b []byte) (consumed int, ev inputEvent, hasEv bool) {
	if len(b) == 1 {
		return 1, inputEvent{
			kind: inputKey,
			key: keyEventPayload{
				Key:    "escape",
				Action: "press",
			},
		}, true
	}

	switch b[1] {
	case '[':
		return parseCSI(b)
	case 'O':
		if len(b) >= 3 {
			if keyName, ok := ss3KeyName(b[2]); ok {
				return 3, inputEvent{
					kind: inputKey,
					key: keyEventPayload{
						Key:    keyName,
						Action: "press",
					},
				}, true
			}
		}
	}

	// Legacy Meta/Alt + key: ESC followed by digit, control byte, or UTF-8 rune.
	if b[1] >= '0' && b[1] <= '9' {
		return 2, inputEvent{
			kind:     inputSwitchTab,
			tabIndex: digitToTabIndex(b[1]),
		}, true
	}

	if b[1] < 0x20 || b[1] == 0x7f {
		return 2, inputEvent{
			kind: inputKey,
			key:  controlByteKeyEvent(b[1], modAlt),
		}, true
	}

	r, size := utf8.DecodeRune(b[1:])
	return 1 + size, inputEvent{
		kind: inputKey,
		key:  runeKeyEvent(r, modAlt, "press"),
	}, true
}

func parseCSI(b []byte) (consumed int, ev inputEvent, hasEv bool) {
	// Find CSI final byte (0x40..0x7e).
	end := -1
	for j := 2; j < len(b); j++ {
		if b[j] >= 0x40 && b[j] <= 0x7e {
			end = j
			break
		}
		if b[j] < 0x20 || b[j] > 0x3f {
			// Not a valid CSI sequence; treat ESC as standalone escape.
			return 1, inputEvent{
				kind: inputKey,
				key:  keyEventPayload{Key: "escape", Action: "press"},
			}, true
		}
	}
	if end < 0 {
		// Unterminated CSI; consume ESC as standalone escape.
		return 1, inputEvent{
			kind: inputKey,
			key:  keyEventPayload{Key: "escape", Action: "press"},
		}, true
	}

	consumed = end + 1
	params := string(b[2:end])
	final := b[end]

	// Focus events
	if params == "" && final == 'I' {
		return consumed, inputEvent{kind: inputFocus, focusIn: true}, true
	}
	if params == "" && final == 'O' {
		return consumed, inputEvent{kind: inputFocus, focusIn: false}, true
	}

	// Ignore private CSI reports/responses (SGR mouse \x1b[<...M/m, DA \x1b[?...c, Kitty query \x1b[?1u, etc.)
	if len(params) > 0 && (params[0] == '<' || params[0] == '?' || params[0] == '>' || params[0] == '=') {
		return consumed, inputEvent{}, false
	}

	// Shift+Tab (Backtab)
	if params == "" && final == 'Z' {
		return consumed, inputEvent{
			kind: inputKey,
			key: keyEventPayload{
				Key:    "tab",
				Mods:   "shift",
				Action: "press",
			},
		}, true
	}

	// Kitty keyboard protocol CSI u
	if final == 'u' {
		ev, ok := parseKittyCSIu(params)
		return consumed, ev, ok
	}

	// CSI ... ~ (modifyOtherKeys or functional keys)
	if final == '~' {
		ev, ok := parseCSITilde(params)
		return consumed, ev, ok
	}

	// CSI [1[;<mods>[:<event>]]] <final> for arrows, Home, End, F1-F4
	if keyName, ok := csiLetterKeyName(final); ok {
		mods, action, ok := parseCSILetterParams(params)
		if !ok {
			return consumed, inputEvent{}, false
		}
		return consumed, inputEvent{
			kind: inputKey,
			key: keyEventPayload{
				Key:    keyName,
				Mods:   formatMods(mods),
				Action: action,
			},
		}, true
	}

	// Unrecognized CSI sequence (e.g. terminal status response): drop silently.
	return consumed, inputEvent{}, false
}

func parseModifierAndAction(part string) (mods int, action string, ok bool) {
	action = "press"
	if part == "" {
		return 0, action, true
	}
	modStr := part
	if colon := strings.IndexByte(part, ':'); colon >= 0 {
		modStr = part[:colon]
		et, err := strconv.Atoi(part[colon+1:])
		if err != nil {
			return 0, "", false
		}
		switch et {
		case 1:
			action = "press"
		case 2:
			action = "repeat"
		case 3:
			action = "release"
		default:
			return 0, "", false
		}
	}
	if modStr == "" {
		return 0, action, true
	}
	n, err := strconv.Atoi(modStr)
	if err != nil || n < 1 {
		return 0, "", false
	}
	return n - 1, action, true
}

func parseCSILetterParams(params string) (mods int, action string, ok bool) {
	if params == "" {
		return 0, "press", true
	}
	parts := strings.Split(params, ";")
	if len(parts) == 1 {
		if parts[0] == "1" {
			return 0, "press", true
		}
		return 0, "", false
	}
	if len(parts) == 2 && (parts[0] == "" || parts[0] == "1") {
		return parseModifierAndAction(parts[1])
	}
	return 0, "", false
}

func parseCSITilde(params string) (inputEvent, bool) {
	parts := strings.Split(params, ";")
	if len(parts) == 0 || parts[0] == "" {
		return inputEvent{}, false
	}

	// xterm modifyOtherKeys: CSI 27 ; <mods> ; <codepoint> ~
	if parts[0] == "27" && len(parts) == 3 {
		mods, action, ok := parseModifierAndAction(parts[1])
		if !ok {
			return inputEvent{}, false
		}
		cp, err := strconv.Atoi(parts[2])
		if err != nil {
			return inputEvent{}, false
		}
		return decodeCodepointEvent(cp, 0, 0, mods, action)
	}

	num, err := strconv.Atoi(parts[0])
	if err != nil {
		return inputEvent{}, false
	}
	keyName, ok := csiTildeKeyName(num)
	if !ok {
		return inputEvent{}, false
	}

	mods := 0
	action := "press"
	if len(parts) >= 2 {
		mods, action, ok = parseModifierAndAction(parts[1])
		if !ok {
			return inputEvent{}, false
		}
	}

	return inputEvent{
		kind: inputKey,
		key: keyEventPayload{
			Key:    keyName,
			Mods:   formatMods(mods),
			Action: action,
		},
	}, true
}

func parseKittyCSIu(params string) (inputEvent, bool) {
	parts := strings.Split(params, ";")
	if len(parts) == 0 || parts[0] == "" {
		return inputEvent{}, false
	}

	keySub := strings.Split(parts[0], ":")
	cp, err := strconv.Atoi(keySub[0])
	if err != nil {
		return inputEvent{}, false
	}
	var shiftedCP, baseCP int
	if len(keySub) >= 2 && keySub[1] != "" {
		shiftedCP, _ = strconv.Atoi(keySub[1])
	}
	if len(keySub) >= 3 && keySub[2] != "" {
		baseCP, _ = strconv.Atoi(keySub[2])
	}

	mods := 0
	action := "press"
	if len(parts) >= 2 {
		var ok bool
		mods, action, ok = parseModifierAndAction(parts[1])
		if !ok {
			return inputEvent{}, false
		}
	}

	return decodeCodepointEvent(cp, shiftedCP, baseCP, mods, action)
}

func decodeCodepointEvent(cp, shiftedCP, baseCP, mods int, action string) (inputEvent, bool) {
	// Hardcoded Alt+0..9 tab switching (Alt only, ignoring lock bits).
	nonLockMods := mods & (modShift | modCtrl | modAlt | modSuper)
	if nonLockMods == modAlt && cp >= '0' && cp <= '9' {
		if action == "release" {
			return inputEvent{}, false
		}
		return inputEvent{
			kind:     inputSwitchTab,
			tabIndex: digitToTabIndex(byte(cp)),
		}, true
	}

	// Hardcoded Ctrl+\ detach.
	if nonLockMods == modCtrl && cp == '\\' {
		if action == "release" {
			return inputEvent{}, false
		}
		return inputEvent{kind: inputDetach}, true
	}

	// Functional / special codepoints
	if keyName, ok := specialCodepointKeyName(cp); ok {
		ev := keyEventPayload{
			Key:    keyName,
			Mods:   formatMods(mods),
			Action: action,
		}
		if cp == ' ' {
			ev.UnshiftedCodepoint = ' '
			if nonLockMods&(modCtrl|modAlt|modSuper) == 0 {
				ev.Text = " "
			}
		}
		return inputEvent{kind: inputKey, key: ev}, true
	}

	// Printable / Unicode codepoint
	r := rune(cp)
	if !utf8.ValidRune(r) {
		return inputEvent{}, false
	}

	keyLookupRune := r
	if baseCP > 0 && utf8.ValidRune(rune(baseCP)) {
		keyLookupRune = rune(baseCP)
	}
	keyName, unshifted, implicitShift := lookupRuneKey(keyLookupRune)
	if unshifted == 0 {
		unshifted = r
	}
	if baseCP == 0 && implicitShift {
		mods |= modShift
	}

	var text string
	var consumedMods string
	if nonLockMods&(modCtrl|modAlt|modSuper) == 0 && action != "release" {
		if mods&modShift != 0 {
			if shiftedCP > 0 && utf8.ValidRune(rune(shiftedCP)) {
				text = string(rune(shiftedCP))
			} else if implicitShift {
				text = string(r)
			} else {
				text = string(shiftUSRune(r))
			}
			consumedMods = "shift"
		} else {
			text = string(r)
		}
	}

	return inputEvent{
		kind: inputKey,
		key: keyEventPayload{
			Key:                keyName,
			Mods:               formatMods(mods),
			ConsumedMods:       consumedMods,
			Text:               text,
			UnshiftedCodepoint: int(unshifted),
			Action:             action,
		},
	}, true
}

func controlByteKeyEvent(b byte, extraMods int) keyEventPayload {
	switch b {
	case 0x00:
		return keyEventPayload{
			Key:                "space",
			Mods:               formatMods(modCtrl | extraMods),
			UnshiftedCodepoint: ' ',
			Action:             "press",
		}
	case 0x08:
		return keyEventPayload{
			Key:                "key_h",
			Mods:               formatMods(modCtrl | extraMods),
			UnshiftedCodepoint: 'h',
			Action:             "press",
		}
	case 0x09:
		return keyEventPayload{
			Key:    "tab",
			Mods:   formatMods(extraMods),
			Action: "press",
		}
	case 0x0a:
		return keyEventPayload{
			Key:                "key_j",
			Mods:               formatMods(modCtrl | extraMods),
			UnshiftedCodepoint: 'j',
			Action:             "press",
		}
	case 0x0d:
		return keyEventPayload{
			Key:    "enter",
			Mods:   formatMods(extraMods),
			Action: "press",
		}
	case 0x1b:
		return keyEventPayload{
			Key:    "escape",
			Mods:   formatMods(extraMods),
			Action: "press",
		}
	case 0x1d:
		return keyEventPayload{
			Key:                "bracket_right",
			Mods:               formatMods(modCtrl | extraMods),
			UnshiftedCodepoint: ']',
			Action:             "press",
		}
	case 0x1e:
		return keyEventPayload{
			Key:                "digit_6",
			Mods:               formatMods(modCtrl | extraMods),
			UnshiftedCodepoint: '6',
			Action:             "press",
		}
	case 0x1f:
		return keyEventPayload{
			Key:                "slash",
			Mods:               formatMods(modCtrl | extraMods),
			UnshiftedCodepoint: '/',
			Action:             "press",
		}
	case 0x7f:
		return keyEventPayload{
			Key:    "backspace",
			Mods:   formatMods(extraMods),
			Action: "press",
		}
	default:
		if b >= 0x01 && b <= 0x1a {
			ch := rune('a' + (b - 1))
			return keyEventPayload{
				Key:                "key_" + string(ch),
				Mods:               formatMods(modCtrl | extraMods),
				UnshiftedCodepoint: int(ch),
				Action:             "press",
			}
		}
		return keyEventPayload{
			Key:    "unidentified",
			Mods:   formatMods(extraMods),
			Action: "press",
		}
	}
}

func runeKeyEvent(r rune, extraMods int, action string) keyEventPayload {
	keyName, unshifted, shifted := lookupRuneKey(r)
	mods := extraMods
	if shifted {
		mods |= modShift
	}
	var text string
	var consumedMods string
	if mods&(modCtrl|modAlt|modSuper) == 0 {
		text = string(r)
		if shifted {
			consumedMods = "shift"
		}
	}
	return keyEventPayload{
		Key:                keyName,
		Mods:               formatMods(mods),
		ConsumedMods:       consumedMods,
		Text:               text,
		UnshiftedCodepoint: int(unshifted),
		Action:             action,
	}
}

func lookupRuneKey(r rune) (keyName string, unshifted rune, shifted bool) {
	if r >= 'a' && r <= 'z' {
		return "key_" + string(r), r, false
	}
	if r >= 'A' && r <= 'Z' {
		lo := r + ('a' - 'A')
		return "key_" + string(lo), lo, true
	}
	if r >= '0' && r <= '9' {
		return "digit_" + string(r), r, false
	}
	switch r {
	case ' ':
		return "space", ' ', false
	case '!':
		return "digit_1", '1', true
	case '@':
		return "digit_2", '2', true
	case '#':
		return "digit_3", '3', true
	case '$':
		return "digit_4", '4', true
	case '%':
		return "digit_5", '5', true
	case '^':
		return "digit_6", '6', true
	case '&':
		return "digit_7", '7', true
	case '*':
		return "digit_8", '8', true
	case '(':
		return "digit_9", '9', true
	case ')':
		return "digit_0", '0', true
	case '`':
		return "backquote", '`', false
	case '~':
		return "backquote", '`', true
	case '-':
		return "minus", '-', false
	case '_':
		return "minus", '-', true
	case '=':
		return "equal", '=', false
	case '+':
		return "equal", '=', true
	case '[':
		return "bracket_left", '[', false
	case '{':
		return "bracket_left", '[', true
	case ']':
		return "bracket_right", ']', false
	case '}':
		return "bracket_right", ']', true
	case '\\':
		return "backslash", '\\', false
	case '|':
		return "backslash", '\\', true
	case ';':
		return "semicolon", ';', false
	case ':':
		return "semicolon", ';', true
	case '\'':
		return "quote", '\'', false
	case '"':
		return "quote", '\'', true
	case ',':
		return "comma", ',', false
	case '<':
		return "comma", ',', true
	case '.':
		return "period", '.', false
	case '>':
		return "period", '.', true
	case '/':
		return "slash", '/', false
	case '?':
		return "slash", '/', true
	}
	return "unidentified", r, false
}

func shiftUSRune(r rune) rune {
	if r >= 'a' && r <= 'z' {
		return unicode.ToUpper(r)
	}
	switch r {
	case '1':
		return '!'
	case '2':
		return '@'
	case '3':
		return '#'
	case '4':
		return '$'
	case '5':
		return '%'
	case '6':
		return '^'
	case '7':
		return '&'
	case '8':
		return '*'
	case '9':
		return '('
	case '0':
		return ')'
	case '`':
		return '~'
	case '-':
		return '_'
	case '=':
		return '+'
	case '[':
		return '{'
	case ']':
		return '}'
	case '\\':
		return '|'
	case ';':
		return ':'
	case '\'':
		return '"'
	case ',':
		return '<'
	case '.':
		return '>'
	case '/':
		return '?'
	}
	return r
}

func specialCodepointKeyName(cp int) (string, bool) {
	switch cp {
	case 9:
		return "tab", true
	case 13:
		return "enter", true
	case 27:
		return "escape", true
	case 32:
		return "space", true
	case 127:
		return "backspace", true
	case 57358:
		return "caps_lock", true
	case 57359:
		return "scroll_lock", true
	case 57360:
		return "num_lock", true
	case 57361:
		return "print_screen", true
	case 57362:
		return "pause", true
	case 57363:
		return "context_menu", true
	case 57376:
		return "f13", true
	case 57377:
		return "f14", true
	case 57378:
		return "f15", true
	case 57379:
		return "f16", true
	case 57380:
		return "f17", true
	case 57381:
		return "f18", true
	case 57382:
		return "f19", true
	case 57383:
		return "f20", true
	case 57384:
		return "f21", true
	case 57385:
		return "f22", true
	case 57386:
		return "f23", true
	case 57387:
		return "f24", true
	case 57388:
		return "f25", true
	case 57399:
		return "numpad_0", true
	case 57400:
		return "numpad_1", true
	case 57401:
		return "numpad_2", true
	case 57402:
		return "numpad_3", true
	case 57403:
		return "numpad_4", true
	case 57404:
		return "numpad_5", true
	case 57405:
		return "numpad_6", true
	case 57406:
		return "numpad_7", true
	case 57407:
		return "numpad_8", true
	case 57408:
		return "numpad_9", true
	case 57409:
		return "numpad_decimal", true
	case 57410:
		return "numpad_divide", true
	case 57411:
		return "numpad_multiply", true
	case 57412:
		return "numpad_subtract", true
	case 57413:
		return "numpad_add", true
	case 57414:
		return "numpad_enter", true
	case 57415:
		return "numpad_equal", true
	case 57417:
		return "numpad_left", true
	case 57418:
		return "numpad_right", true
	case 57419:
		return "numpad_up", true
	case 57420:
		return "numpad_down", true
	case 57421:
		return "numpad_page_up", true
	case 57422:
		return "numpad_page_down", true
	case 57423:
		return "numpad_home", true
	case 57424:
		return "numpad_end", true
	case 57425:
		return "numpad_insert", true
	case 57426:
		return "numpad_delete", true
	case 57427:
		return "numpad_begin", true
	case 57441:
		return "shift_left", true
	case 57442:
		return "control_left", true
	case 57443:
		return "alt_left", true
	case 57444:
		return "meta_left", true
	case 57447:
		return "shift_right", true
	case 57448:
		return "control_right", true
	case 57449:
		return "alt_right", true
	case 57450:
		return "meta_right", true
	}
	return "", false
}

func csiLetterKeyName(final byte) (string, bool) {
	switch final {
	case 'A':
		return "arrow_up", true
	case 'B':
		return "arrow_down", true
	case 'C':
		return "arrow_right", true
	case 'D':
		return "arrow_left", true
	case 'E':
		return "numpad_begin", true
	case 'F':
		return "end", true
	case 'H':
		return "home", true
	case 'P':
		return "f1", true
	case 'Q':
		return "f2", true
	case 'R':
		return "f3", true
	case 'S':
		return "f4", true
	}
	return "", false
}

func ss3KeyName(b byte) (string, bool) {
	switch b {
	case 'A':
		return "arrow_up", true
	case 'B':
		return "arrow_down", true
	case 'C':
		return "arrow_right", true
	case 'D':
		return "arrow_left", true
	case 'F':
		return "end", true
	case 'H':
		return "home", true
	case 'M':
		return "numpad_enter", true
	case 'P':
		return "f1", true
	case 'Q':
		return "f2", true
	case 'R':
		return "f3", true
	case 'S':
		return "f4", true
	}
	return "", false
}

func csiTildeKeyName(num int) (string, bool) {
	switch num {
	case 1, 7:
		return "home", true
	case 2:
		return "insert", true
	case 3:
		return "delete", true
	case 4, 8:
		return "end", true
	case 5:
		return "page_up", true
	case 6:
		return "page_down", true
	case 11:
		return "f1", true
	case 12:
		return "f2", true
	case 13:
		return "f3", true
	case 14:
		return "f4", true
	case 15:
		return "f5", true
	case 17:
		return "f6", true
	case 18:
		return "f7", true
	case 19:
		return "f8", true
	case 20:
		return "f9", true
	case 21:
		return "f10", true
	case 23:
		return "f11", true
	case 24:
		return "f12", true
	case 29:
		return "context_menu", true
	case 57427:
		return "numpad_begin", true
	}
	return "", false
}
