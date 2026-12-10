package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	// Logger prefixes.
	executorPrefix = "DEBUG [smite_scenarios::executor] "
	irPrefix       = "DEBUG [smite_scenarios::scenarios::ir] "
	// Setup's and ping_pong's lines.
	scenariosPrefix = "DEBUG [smite_scenarios::scenarios] "

	channelID = "1833053b069125574f38f5d5d89131ce35659a767e9a857240a2337961d09500"
)

func TestParseLine(t *testing.T) {
	tests := []struct {
		line string
		want entry
	}{
		// Messages.
		{executorPrefix + "[164.685\u00b5s] sending open_channel(32): temporary_channel_id=" + channelID,
			entry{kind: sent, text: "open_channel(32)"}},
		{executorPrefix + "[97.169746ms] sending announcement_signatures(259)",
			entry{kind: sent, text: "announcement_signatures(259)"}},
		{executorPrefix + "[1.2s] sending update_add_htlc(128) (undecodable)",
			entry{kind: sent, text: "update_add_htlc(128)"}},
		{executorPrefix + "[1.2s] sending unknown(65535) (undecodable)",
			entry{kind: sent, text: "unknown(65535)"}},
		{executorPrefix + "[1.2s] sending 1-byte message without a type",
			entry{kind: sent, text: "untyped"}},
		{executorPrefix + "[1.2s] sending 0-byte message without a type",
			entry{kind: sent, text: "untyped"}},
		{executorPrefix + "[8.577674ms] received accept_channel(33): temporary_channel_id=" + channelID,
			entry{kind: received, text: "accept_channel(33)"}},
		{executorPrefix + "[8ms] received accept_channel2(65): temporary_channel_id=" + channelID,
			entry{kind: received, text: "accept_channel2(65)"}},
		{scenariosPrefix + "[1.3s] received warning(1): channel_id=" + channelID + `, data="bad"`,
			entry{kind: received, text: "warning(1)", data: `"bad"`}},
		// data contains other rules' patterns.
		{executorPrefix + "[692ms] received error(17): channel_id=" + channelID +
			`, data="] sending open_channel(32) ] peer error (parked: true) data=x"`,
			entry{kind: received, text: "error(17)",
				data: `"] sending open_channel(32) ] peer error (parked: true) data=x"`}},
		{executorPrefix + "[692ms] received error(17): channel_id=" + channelID +
			`, data="Test case ran successfully!"`,
			entry{kind: received, text: "error(17)", data: `"Test case ran successfully!"`}},
		{executorPrefix + "[692ms] received warning(1): channel_id=" + channelID +
			`, data="1-byte message without a type"`,
			entry{kind: received, text: "warning(1)", data: `"1-byte message without a type"`}},

		// Setup's messages aren't timed.
		{scenariosPrefix + "received channel_update(258)", entry{}},
		{scenariosPrefix + "Handshake complete, received target init", entry{}},
		{scenariosPrefix + "received warning(1): channel_id=" + channelID +
			`, data="[1s] sending open_channel(32)"`, entry{}},
		// Operations' lines.
		{executorPrefix + "[173.833\u00b5s] RecvAcceptChannel: waiting", entry{}},
		{executorPrefix + "[20.726381ms] MineBlocks: mined 8 block(s)", entry{}},

		// Executions.
		{irPrefix + "[1.2s] Program executed successfully",
			entry{kind: execution, text: "completed"}},
		{irPrefix + "[1.2s] execute connection error: IO error: Resource temporarily unavailable (os error 11)",
			entry{kind: execution, text: "connection error: IO error: Resource temporarily unavailable (os error 11)"}},
		{irPrefix + "[1.2s] execute rpc error: /addinvoice failed: timed out",
			entry{kind: execution, text: "rpc error: /addinvoice failed: timed out"}},
		{irPrefix + "[1.2s] unexpected message: expected funding_signed(35), got warning(1)",
			entry{kind: execution, text: "unexpected message: expected funding_signed(35), got warning(1)"}},
		{irPrefix + "[692.275106ms] peer error (parked: false)", entry{kind: peerError}},
		{irPrefix + "[1.2s] insufficient funds: insufficient funds to cover funding amount and fee: required 2 BTC, available 1 BTC",
			entry{kind: execution, text: "insufficient funds: insufficient funds to cover funding amount and fee: required 2 BTC, available 1 BTC"}},
		{irPrefix + "[1.2s] suppressed known violation: lnd sent a bad alias",
			entry{kind: execution, text: "known violation: lnd sent a bad alias"}},
		// Matches only at the start of the message, not after the
		// "ping_pong: " for a failed ping_pong.
		{irPrefix + "[1.2s] ping_pong: Program executed successfully", entry{}},
		{irPrefix + "[1.2s] ping_pong: peer error (parked: false)", entry{}},

		// Outcomes.
		{"INFO  [smite::scenarios] Test case ran successfully!", entry{kind: outcome, text: "ok"}},
		{"ERROR [smite::runners] Test case failed: target hung",
			entry{kind: outcome, text: "failed: target hung"}},
		{"ERROR [smite::scenarios] Failed to initialize scenario: lnd: not ready",
			entry{kind: outcome, text: "setup failed: lnd: not ready"}},
		{"WARN  [smite::runners] Skipping test case", entry{kind: outcome, text: "skipped"}},
		{"thread 'main' (3444152) panicked at smite-scenarios/src/executor.rs:100:9:",
			entry{kind: panicked, text: "smite-scenarios/src/executor.rs:100:9"}},
		// Not a log record.
		{"Test case ran successfully!", entry{}},
		{"stderr: INFO  [smite::scenarios] Test case ran successfully!", entry{}},
		{irPrefix + "[1s] thread 'main' (1) panicked at src/x.rs:1:2:", entry{}},
		{"", entry{}},
	}
	for _, tc := range tests {
		got, err := parseLine(tc.line)
		if err != nil {
			t.Errorf("parseLine(%q): %v", tc.line, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parseLine(%q) = %+v, want %+v", tc.line, got, tc.want)
		}
	}
}

func TestParseLineUnknownMessage(t *testing.T) {
	for _, desc := range []string{
		"open_channel",
		"open_channel(32) hex=00",
		"Open_channel(32)",
		"open_channel(x)",
		"",
	} {
		for _, dir := range []string{"sending ", "received "} {
			line := executorPrefix + "[1s] " + dir + desc
			if _, err := parseLine(line); err == nil {
				t.Errorf("parseLine(%q) succeeded, want error", line)
			}
		}
	}
}

func TestSummarize(t *testing.T) {
	log := strings.Join([]string{
		scenariosPrefix + "Handshake complete, received target init",
		scenariosPrefix + "received channel_update(258)",
		"INFO  [smite::scenarios] Scenario initialized! Executing input...",
		irPrefix + "[17\u00b5s] Executing IR program (5 instructions, 100 input bytes)",
		executorPrefix + "[164\u00b5s] sending open_channel(32): temporary_channel_id=" + channelID,
		executorPrefix + "[173\u00b5s] RecvAcceptChannel: waiting",
		executorPrefix + "[8ms] received accept_channel(33): temporary_channel_id=" + channelID,
		executorPrefix + "[12ms] sending funding_created(34): temporary_channel_id=" + channelID,
		executorPrefix + "[13ms] received channel_update(258)",
		executorPrefix + "[14ms] received error(17): channel_id=" + channelID + `, data="first"`,
		executorPrefix + "[97ms] sending open_channel(32): temporary_channel_id=" + channelID,
		executorPrefix + "[98ms] sending 1-byte message without a type",
		executorPrefix + "[99ms] received error(17): channel_id=" + channelID + `, data="fee\ttoo low"`,
		irPrefix + "[692ms] peer error (parked: false)",
		// The final ping_pong's messages count, but don't change the
		// execution.
		scenariosPrefix + "[693ms] received error(17): channel_id=" + channelID + `, data="again"`,
		irPrefix + "[693ms] Target responded with pong",
		"INFO  [smite::scenarios] Test case ran successfully!",
	}, "\n")
	s, err := summarize(strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct{ name, got, want string }{
		{"outcome", s.outcome, "ok"},
		{"execution", s.execution, `peer error: "fee\ttoo low"`},
		{"sent", s.sent.String(), "open_channel(32)=2 funding_created(34)=1 untyped=1"},
		{"received", s.received.String(),
			"accept_channel(33)=1 channel_update(258)=1 error(17)=3"},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}
}

func TestSummarizeOutcome(t *testing.T) {
	tests := []struct {
		name, log, outcome, execution string
	}{
		{"cut off",
			executorPrefix + "[1ms] sending open_channel(32)\n",
			"no result", ""},
		{"empty", "", "no result", ""},
		{"failed without execution",
			"ERROR [smite::runners] Test case failed: decode error: bad\n",
			"failed: decode error: bad", ""},
		{"failed after execution",
			irPrefix + "[1s] execute rpc error: /addinvoice failed: timed out\n" +
				"ERROR [smite::runners] Test case failed: rpc error: /addinvoice failed: timed out\n",
			"failed: rpc error: /addinvoice failed: timed out", "rpc error: /addinvoice failed: timed out"},
		{"panic",
			irPrefix + "[1s] Program executed successfully\n" +
				"thread 'main' (3444152) panicked at smite-scenarios/src/executor.rs:100:9:\n" +
				"index out of bounds\n" +
				"note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n",
			"panic: smite-scenarios/src/executor.rs:100:9: index out of bounds", "completed"},
		{"panic after ok",
			irPrefix + "[1s] Program executed successfully\n" +
				"INFO  [smite::scenarios] Test case ran successfully!\n" +
				"thread 'main' (3444152) panicked at smite/src/process.rs:1:2:\n" +
				"boom\n",
			"panic: smite/src/process.rs:1:2: boom", "completed"},
		{"panic cut off",
			"thread '<unnamed>' (3444153) panicked at src/x.rs:1:2:\n",
			"panic: src/x.rs:1:2", ""},
		{"long line",
			executorPrefix + "[1s] received error(17): channel_id=" + channelID +
				`, data="` + strings.Repeat("x", 100_000) + `"` + "\n" +
				irPrefix + "[1s] peer error (parked: false)\n",
			"no result", `peer error: "` + strings.Repeat("x", 100_000) + `"`},
	}
	for _, tc := range tests {
		s, err := summarize(strings.NewReader(tc.log))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if s.outcome != tc.outcome || s.execution != tc.execution {
			t.Errorf("%s: outcome %q, execution %q; want %q, %q",
				tc.name, s.outcome, s.execution, tc.outcome, tc.execution)
		}
	}
}

func TestSummarizeErrors(t *testing.T) {
	tests := []struct {
		name, log, want string
	}{
		{"ok without execution",
			irPrefix + "[1s] Target responded with pong\n" +
				"INFO  [smite::scenarios] Test case ran successfully!\n",
			"isn't logged"},
		{"peer error without error",
			executorPrefix + "[1s] received warning(1): channel_id=" + channelID + `, data="w"` + "\n" +
				irPrefix + "[1s] peer error (parked: false)\n",
			"line 2: peer error"},
		{"unknown message",
			scenariosPrefix + "received init(16)\n" +
				executorPrefix + "[1s] sending something new\n",
			"line 2: unknown message description: something new"},
	}
	for _, tc := range tests {
		_, err := summarize(strings.NewReader(tc.log))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want one containing %q", tc.name, err, tc.want)
		}
	}
}

// writeLog writes content to dir/input/scenario.log and returns its path.
func writeLog(t *testing.T, dir, input, content string) string {
	t.Helper()
	path := filepath.Join(dir, input, "scenario.log")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	b := writeLog(t, dir, "id:000001,src:000000", irPrefix+"[1s] execute connection error: a\tb\n")
	a := writeLog(t, dir, "000002", executorPrefix+"[1ms] sending stfu(2)\n"+
		executorPrefix+"[2ms] received stfu(2)\n"+
		irPrefix+"[3ms] Program executed successfully\n"+
		"INFO  [smite::scenarios] Test case ran successfully!\n")
	c := writeLog(t, dir, "000003", "ERROR [smite::runners] Test case failed: c\td\n")

	var out strings.Builder
	if err := run([]string{b, a, c}, &out); err != nil {
		t.Fatal(err)
	}
	// Rows follow the arguments' order, and tabs become spaces.
	want := "input\toutcome\texecution\tsent\treceived\n" +
		"id:000001,src:000000\tno result\tconnection error: a b\t\t\n" +
		"000002\tok\tcompleted\tstfu(2)=1\tstfu(2)=1\n" +
		"000003\tfailed: c d\t\t\t\n"
	if out.String() != want {
		t.Errorf("run output:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestRunError(t *testing.T) {
	dir := t.TempDir()
	good := writeLog(t, dir, "000001", "ERROR [smite::runners] Test case failed: x\n")
	// Passed, but doesn't say how execution ended.
	bad := writeLog(t, dir, "000002", "INFO  [smite::scenarios] Test case ran successfully!\n")
	var out strings.Builder
	err := run([]string{good, bad}, &out)
	if err == nil || !strings.HasPrefix(err.Error(), bad+": ") {
		t.Errorf("run error %v, want one naming %s", err, bad)
	}
	if out.Len() != 0 {
		t.Errorf("run wrote %q, want nothing", out.String())
	}
}
