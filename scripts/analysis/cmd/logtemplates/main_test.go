package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTemplate(t *testing.T) {
	tests := []struct{ in, want string }{
		{
			"Channel short_chan_id=103:1:0 is now active, took 15ms",
			"Channel short_chan_id=<n>:<n>:<n> is now active, took <n>",
		},
		{
			"[22.310976ms] sending open_channel(32): temporary_channel_id=6d5d4e9d7cbe063b45d0fd0221563df5a8907af36f1a7b96f972208cbaccc708",
			"[<n>.<n>] sending open_channel(<n>): temporary_channel_id=<hex>",
		},
		{"[3.079\u00b5s] Executing", "[<n>.<n>] Executing"},
		{
			"Peer(03649d2c4d2d80abcb29f341ae675d5d488778f238a571f0ab38cb114928ab64d8): ProtocolV2 enabled",
			"Peer(<hex>): ProtocolV2 enabled",
		},
		{"txid=deadbeefdeadbeef:0 rev=e503de", "txid=<hex>:<n> rev=e503de"},
		{"scid=103x1x0 at 127.0.0.1:9735", "scid=<n> at <n>.<n>.<n>.<n>:<n>"},
		// Decimal numbers of 16 or more digits are also hex strings.
		{
			"short_chan_id=113249697726464 short_chan_id=9172964830557421567",
			"short_chan_id=<n> short_chan_id=<n>",
		},
		{
			"00000000  01 02  |..|\nx\n00000000  03 04  |..|",
			"<hexdump>\nx\n<hexdump>",
		},
	}
	for _, tc := range tests {
		if got := template(tc.in); got != tc.want {
			t.Errorf("template(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFormats(t *testing.T) {
	lnd := formats["lnd"].FindStringSubmatch("2026-11-17 14:30:26.963 [INF] LTND: Shutdown complete")
	if lnd == nil || lnd[1] != "INF" || lnd[2] != "LTND" || lnd[3] != "Shutdown complete" {
		t.Errorf("lnd: got %q", lnd)
	}
	smite := formats["smite"].FindStringSubmatch("WARN  [smite::process] lnd: still running")
	if smite == nil || smite[1] != "WARN" || smite[2] != "smite::process" || smite[3] != "lnd: still running" {
		t.Errorf("smite: got %q", smite)
	}
	if formats["lnd"].MatchString("goroutine 1 [running]:") {
		t.Error("lnd matched a continuation line")
	}
}

func TestTemplateHexDumpAndIds(t *testing.T) {
	in := "PkScript: {\n" +
		"    00000000  00 20 81 28 b4 28 ad 0f  4d 0f 04 b4 f5 1b fd 25  |. .(.(..M......%|\n" +
		"    00000010  44 24                                             |D$|\n" +
		"   }\n" +
		"Funding target wallet at bcrt1q6f2kf2nfl9ah7zywrh9r7cukjkpxzh59qc2y0k"
	want := "PkScript: {\n" +
		"    <hexdump>\n" +
		"   }\n" +
		"Funding target wallet at <id>"
	if got := template(in); got != want {
		t.Errorf("template(%q) = %q, want %q", in, got, want)
	}
}

func TestEscape(t *testing.T) {
	// U+FFFD is valid UTF-8 and kept; U+0085 is a two-byte control character.
	in := "a\tb\r\nc\\d\x04e\xffg\u00b5\ufffd\u0085"
	want := `a\tb\r\nc\\d\x04e\xffg` + "\u00b5\ufffd" + `\xc2\x85`
	if got := escape(in); got != want {
		t.Errorf("escape(%q) = %q, want %q", in, got, want)
	}
}

// writeFile writes content to dir/name, creating name's parent directories.
func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadRecords(t *testing.T) {
	path := writeFile(t, t.TempDir(), "lnd.log", "orphan\n"+
		"2026-11-17 14:30:26.963 [ERR] PEER: first\n"+
		"  continued\n"+
		"2026-11-17 14:30:26.964 [INF] LTND: second\n")
	var got []record
	if err := readRecords(path, formats["lnd"], func(r record) { got = append(got, r) }); err != nil {
		t.Fatal(err)
	}
	want := []record{
		{msg: "orphan", raw: "orphan"},
		{"ERR", "PEER", "first\n  continued", "2026-11-17 14:30:26.963 [ERR] PEER: first\n  continued"},
		{"INF", "LTND", "second", "2026-11-17 14:30:26.964 [INF] LTND: second"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	baseline := writeFile(t, dir, "baseline/scenario.log", "INFO  [main] Version 1\n"+
		"INFO  [main] Baseline only\n")
	a := writeFile(t, dir, "inputs/a/scenario.log", "INFO  [main] Version 2\n"+
		"INFO  [main] Version 2\n"+
		"DEBUG [peer] Received 4 bytes\n"+
		"ERROR [srvr] Failed:\n"+
		"\treason 7\n")
	b := writeFile(t, dir, "inputs/b/scenario.log", "INFO  [main] Version 3\n"+
		"INFO  [peer] Received 5 bytes\n"+
		"INFO  [srvr] Received 6 bytes\n")

	var out strings.Builder
	// Unsorted, so the example inputs show that the files are sorted.
	if err := run(formats["smite"], baseline, []string{b, a}, &out); err != nil {
		t.Fatal(err)
	}

	row := func(fields ...string) string { return strings.Join(fields, "\t") + "\n" }
	want := row("level", "subsystem", "count", "inputs", "baseline_count", "template", "example_input", "example") +
		row("INFO", "main", "3", "2", "1", "Version <n>", "a", "INFO  [main] Version 2") +
		row("ERROR", "srvr", "1", "1", "0", `Failed:\n\treason <n>`, "a", `ERROR [srvr] Failed:\n\treason 7`) +
		// Ties on count and template are broken by level, then subsystem.
		row("DEBUG", "peer", "1", "1", "0", "Received <n> bytes", "a", "DEBUG [peer] Received 4 bytes") +
		row("INFO", "peer", "1", "1", "0", "Received <n> bytes", "b", "INFO  [peer] Received 5 bytes") +
		row("INFO", "srvr", "1", "1", "0", "Received <n> bytes", "b", "INFO  [srvr] Received 6 bytes") +
		row("INFO", "main", "0", "0", "1", "Baseline only", "", "")
	if got := out.String(); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestRunTruncatesExample(t *testing.T) {
	// The cut splits the two-byte U+00B5, and escape must write the partial
	// character as \xNN.
	header := "INFO  [main] "
	line := header + strings.Repeat("x", maxExample-len(header)-1) + "\u00b5"
	path := writeFile(t, t.TempDir(), "a/scenario.log", line+"\n")

	var out strings.Builder
	if err := run(formats["smite"], "", []string{path}, &out); err != nil {
		t.Fatal(err)
	}

	want := "\t" + line[:maxExample-1] + `\xc2...` + "\n"
	if !strings.HasSuffix(out.String(), want) {
		t.Errorf("got %q, want suffix %q", out.String(), want)
	}
}
