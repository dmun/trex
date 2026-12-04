package main

import (
	"reflect"
	"testing"
)

func TestParseServerCandidates(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []dialCandidate
	}{
		{
			name:  "bare hostname probes https 443, https 7297, http 7297",
			input: "apollo.tail.zoef.net",
			want: []dialCandidate{
				{baseWSURL: "wss://apollo.tail.zoef.net", display: "https://apollo.tail.zoef.net"},
				{baseWSURL: "wss://apollo.tail.zoef.net:7297", display: "https://apollo.tail.zoef.net:7297"},
				{baseWSURL: "ws://apollo.tail.zoef.net:7297", display: "http://apollo.tail.zoef.net:7297"},
			},
		},
		{
			name:  "bare host with account",
			input: "david@apollo.tail.zoef.net",
			want: []dialCandidate{
				{baseWSURL: "wss://apollo.tail.zoef.net", account: "david", display: "https://david@apollo.tail.zoef.net"},
				{baseWSURL: "wss://apollo.tail.zoef.net:7297", account: "david", display: "https://david@apollo.tail.zoef.net:7297"},
				{baseWSURL: "ws://apollo.tail.zoef.net:7297", account: "david", display: "http://david@apollo.tail.zoef.net:7297"},
			},
		},
		{
			name:  "bare host with explicit port",
			input: "apollo.tail.zoef.net:8443",
			want: []dialCandidate{
				{baseWSURL: "wss://apollo.tail.zoef.net:8443", display: "https://apollo.tail.zoef.net:8443"},
				{baseWSURL: "ws://apollo.tail.zoef.net:8443", display: "http://apollo.tail.zoef.net:8443"},
			},
		},
		{
			name:  "explicit https without port",
			input: "https://apollo.tail.zoef.net",
			want: []dialCandidate{
				{baseWSURL: "wss://apollo.tail.zoef.net", display: "https://apollo.tail.zoef.net"},
				{baseWSURL: "wss://apollo.tail.zoef.net:7297", display: "https://apollo.tail.zoef.net:7297"},
			},
		},
		{
			name:  "explicit http with port",
			input: "http://apollo.tail.zoef.net:7297",
			want: []dialCandidate{
				{baseWSURL: "ws://apollo.tail.zoef.net:7297", display: "http://apollo.tail.zoef.net:7297"},
			},
		},
		{
			name:  "unix socket",
			input: "unix:///run/user/1000/rex/server.sock",
			want: []dialCandidate{
				{baseWSURL: "ws://localhost", unixPath: "/run/user/1000/rex/server.sock", display: "unix:///run/user/1000/rex/server.sock"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseServerCandidates(tc.input)
			if err != nil {
				t.Fatalf("parseServerCandidates(%q) unexpected error: %v", tc.input, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parseServerCandidates(%q)\ngot:  %+v\nwant: %+v", tc.input, got, tc.want)
			}
		})
	}
}

func TestStreamFilter(t *testing.T) {
	const nonce uint64 = 424242
	f := newStreamFilter(nonce)

	// Split binary GHOSTSNP + first rex1 APC + remote Kitty keyboard sequences across chunks.
	chunks := [][]byte{
		[]byte("GHOSTSNP\x01\x00binary-header-"),
		[]byte("more-binary\x1b_rex1;42"),
		[]byte("4242;{\"type\":\"resize\",\"cols\":80,\"rows\":24}\x1b\\"),
		[]byte("\x1b_rex1;424242;{\"type\":\"theme\"}\x1b\\hello \x1b[>1u\x1b[?u\x1b[?1049h"),
		[]byte("world\x1b_rex1;999999;{\"fake\":true}\x1b\\!\x1b[>4;2m\x1b[<"),
		[]byte("u\x1b_rex1;424242;{\"type\":\"resize\"}\x1b"),
		[]byte("\\\x1b[32mafter\x1b[0m"),
	}

	var out []byte
	var sawReady bool
	for i, ch := range chunks {
		b, ready := f.Feed(ch)
		if ready {
			sawReady = true
		}
		if i < 2 && ready {
			t.Fatalf("chunk %d marked snapshot ready too early", i)
		}
		out = append(out, b...)
	}

	if !sawReady {
		t.Fatal("snapshot never became ready")
	}

	want := "hello \x1b[?1049hworld\x1b_rex1;999999;{\"fake\":true}\x1b\\!\x1b[32mafter\x1b[0m"
	if string(out) != want {
		t.Fatalf("filtered output = %q, want %q", string(out), want)
	}
}

func TestInputParser(t *testing.T) {
	t.Run("ctrl+c legacy and kitty and modifyOtherKeys", func(t *testing.T) {
		want := keyEventPayload{
			Key:                "key_c",
			Mods:               "ctrl",
			UnshiftedCodepoint: 'c',
			Action:             "press",
		}
		for _, seq := range [][]byte{
			{0x03},
			[]byte("\x1b[99;5u"),
			[]byte("\x1b[27;5;99~"),
		} {
			var p inputParser
			evs := p.Parse(seq)
			if len(evs) != 1 || evs[0].kind != inputKey || evs[0].key != want {
				t.Fatalf("seq %q got %+v, want %+v", seq, evs, want)
			}
		}
	})

	t.Run("ctrl+shift+c modifier ordering", func(t *testing.T) {
		var p inputParser
		evs := p.Parse([]byte("\x1b[99;6u"))
		want := keyEventPayload{
			Key:                "key_c",
			Mods:               "shift+ctrl",
			UnshiftedCodepoint: 'c',
			Action:             "press",
		}
		if len(evs) != 1 || evs[0].kind != inputKey || evs[0].key != want {
			t.Fatalf("Ctrl+Shift+C got %+v, want %+v", evs, want)
		}
	})

	t.Run("printable ascii, shifted, and unicode", func(t *testing.T) {
		var p inputParser
		evs := p.Parse([]byte("aA!é"))
		want := []keyEventPayload{
			{Key: "key_a", Text: "a", UnshiftedCodepoint: 'a', Action: "press"},
			{Key: "key_a", Mods: "shift", ConsumedMods: "shift", Text: "A", UnshiftedCodepoint: 'a', Action: "press"},
			{Key: "digit_1", Mods: "shift", ConsumedMods: "shift", Text: "!", UnshiftedCodepoint: '1', Action: "press"},
			{Key: "unidentified", Text: "é", UnshiftedCodepoint: 'é', Action: "press"},
		}
		if len(evs) != len(want) {
			t.Fatalf("got %d events, want %d: %+v", len(evs), len(want), evs)
		}
		for i := range want {
			if evs[i].kind != inputKey || evs[i].key != want[i] {
				t.Fatalf("event %d got %+v, want %+v", i, evs[i], want[i])
			}
		}
	})

	t.Run("special keys enter, shift+enter, tab, shift+tab, arrows, escape", func(t *testing.T) {
		var p inputParser
		evs := p.Parse([]byte("\r\x1b[13;2u\t\x1b[Z\x1b[1;5C\x1b[27u\x7f\x1b[3~"))
		want := []keyEventPayload{
			{Key: "enter", Action: "press"},
			{Key: "enter", Mods: "shift", Action: "press"},
			{Key: "tab", Action: "press"},
			{Key: "tab", Mods: "shift", Action: "press"},
			{Key: "arrow_right", Mods: "ctrl", Action: "press"},
			{Key: "escape", Action: "press"},
			{Key: "backspace", Action: "press"},
			{Key: "delete", Action: "press"},
		}
		if len(evs) != len(want) {
			t.Fatalf("got %d events, want %d: %+v", len(evs), len(want), evs)
		}
		for i := range want {
			if evs[i].kind != inputKey || evs[i].key != want[i] {
				t.Fatalf("event %d got %+v, want %+v", i, evs[i], want[i])
			}
		}
	})

	t.Run("legacy alt digits and alt+letter", func(t *testing.T) {
		var p inputParser
		evs := p.Parse([]byte("\x1b1"))
		if len(evs) != 1 || evs[0].kind != inputSwitchTab || evs[0].tabIndex != 0 {
			t.Fatalf("Alt+1 got %+v", evs)
		}
		evs = p.Parse([]byte("\x1b9"))
		if len(evs) != 1 || evs[0].kind != inputSwitchTab || evs[0].tabIndex != 8 {
			t.Fatalf("Alt+9 got %+v", evs)
		}
		evs = p.Parse([]byte("\x1b0"))
		if len(evs) != 1 || evs[0].kind != inputSwitchTab || evs[0].tabIndex != 9 {
			t.Fatalf("Alt+0 got %+v", evs)
		}
		evs = p.Parse([]byte("\x1bb"))
		wantAltB := keyEventPayload{Key: "key_b", Mods: "alt", UnshiftedCodepoint: 'b', Action: "press"}
		if len(evs) != 1 || evs[0].kind != inputKey || evs[0].key != wantAltB {
			t.Fatalf("Alt+b got %+v, want %+v", evs, wantAltB)
		}
	})

	t.Run("separate esc then digit is escape then digit", func(t *testing.T) {
		var p inputParser
		evs1 := p.Parse([]byte{0x1b})
		evs2 := p.Parse([]byte{'1'})
		if len(evs1) != 1 || evs1[0].kind != inputKey || evs1[0].key.Key != "escape" {
			t.Fatalf("ESC got %+v", evs1)
		}
		if len(evs2) != 1 || evs2[0].kind != inputKey || evs2[0].key.Key != "digit_1" || evs2[0].key.Text != "1" {
			t.Fatalf("'1' got %+v", evs2)
		}
	})

	t.Run("kitty csi u alt digits", func(t *testing.T) {
		var p inputParser
		evs := p.Parse([]byte("\x1b[50;3u"))
		if len(evs) != 1 || evs[0].kind != inputSwitchTab || evs[0].tabIndex != 1 {
			t.Fatalf("CSI u Alt+2 got %+v", evs)
		}
		evs = p.Parse([]byte("\x1b[51;3:1u"))
		if len(evs) != 1 || evs[0].kind != inputSwitchTab || evs[0].tabIndex != 2 {
			t.Fatalf("CSI u Alt+3 press got %+v", evs)
		}
		evs = p.Parse([]byte("\x1b[51;3:3u"))
		if len(evs) != 0 {
			t.Fatalf("CSI u Alt+3 release should be swallowed, got %+v", evs)
		}
	})

	t.Run("modifyOtherKeys alt digit", func(t *testing.T) {
		var p inputParser
		evs := p.Parse([]byte("\x1b[27;3;52~"))
		if len(evs) != 1 || evs[0].kind != inputSwitchTab || evs[0].tabIndex != 3 {
			t.Fatalf("modifyOtherKeys Alt+4 got %+v", evs)
		}
	})

	t.Run("bracketed paste across chunks emits single paste event", func(t *testing.T) {
		var p inputParser
		if evs := p.Parse([]byte("\x1b[200~hello\x1b1\x1c")); len(evs) != 0 {
			t.Fatalf("mid-paste should not emit yet, got %+v", evs)
		}
		evs := p.Parse([]byte("world\x1b[201~"))
		if len(evs) != 1 || evs[0].kind != inputPaste || evs[0].text != "hello\x1b1\x1cworld" {
			t.Fatalf("bracketed paste got %+v", evs)
		}
	})

	t.Run("ctrl backslash detaches in both legacy and kitty", func(t *testing.T) {
		for _, seq := range [][]byte{{0x1c}, []byte("\x1b[92;5u")} {
			var p inputParser
			evs := p.Parse(seq)
			if len(evs) != 1 || evs[0].kind != inputDetach {
				t.Fatalf("Ctrl+\\ (%q) got %+v", seq, evs)
			}
		}
	})

	t.Run("private CSI responses are ignored", func(t *testing.T) {
		var p inputParser
		evs := p.Parse([]byte("\x1b[?1u\x1b[<0;10;5M\x1b[?62;c"))
		if len(evs) != 0 {
			t.Fatalf("private CSI responses should be ignored, got %+v", evs)
		}
	})
}
