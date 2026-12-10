// scenariosummary summarizes replays of IR programs using smite's debug logs.
//
// Usage:
//
//	scenariosummary <scenario log>...
//
// The logs must be written with RUST_LOG=debug. Each log becomes one TSV row,
// written to stdout after a header row. The columns are:
//
//   - input: the log's directory name, so inputs/<name>/scenario.log yields
//     <name>.
//   - outcome: ok, failed: <reason>, setup failed: <reason>, skipped,
//     panic: <location>: <first line of the message>, or no result if the log
//     ends without one (e.g., the replay timed out).
//   - execution: how the program's execution ended: completed, connection
//     error, rpc error, unexpected message, peer error, insufficient funds, or
//     known violation. Empty if the log doesn't say (e.g., the program didn't
//     decode).
//   - sent: the messages the program sent, as <name>(<type>)=<count> in order
//     of first appearance.
//   - received: the messages received after setup, in the same form.
//
// smite doesn't log pings, or the pongs to its own pings, so they aren't
// counted.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// kind is what a line of a scenario log reports.
type kind int

const (
	other     kind = iota // nothing the summary uses
	sent                  // a message sent; text is its type
	received              // a message received; text is its type, data its data field
	execution             // how execution ended; text is the execution column
	peerError             // execution ended with the last error received
	outcome               // the replay's outcome; text is the outcome column
	panicked              // a panic; text is its location, and its message follows
)

// An entry is what a line of a scenario log reports.
type entry struct {
	kind kind
	text string
	data string
}

// A rule maps the start of a log message to the text of a column, which
// replaces it.
type rule struct {
	prefix, text string
}

// outcomes are the messages of smite_run and its runner.
var outcomes = []rule{
	{"Test case ran successfully!", "ok"},
	{"Test case failed: ", "failed: "},
	{"Failed to initialize scenario: ", "setup failed: "},
	{"Skipping test case", "skipped"},
}

// executions are the IR scenario's messages for how execution ended, apart
// from peer errors.
var executions = []rule{
	{"Program executed successfully", "completed"},
	{"execute connection error: ", "connection error: "},
	{"execute rpc error: ", "rpc error: "},
	{"unexpected message: ", "unexpected message: "},
	{"insufficient funds: ", "insufficient funds: "},
	{"suppressed known violation: ", "known violation: "},
}

var (
	// logRecord matches a line of smite's log (logtemplates' smite format).
	// The submatch is the log message.
	logRecord = regexp.MustCompile(`^(?:ERROR|WARN|INFO|DEBUG|TRACE) *\[[^\]]*\] (.*)$`)
	// timed matches a log message timed from the start of the program:
	// [<elapsed>] <message>.
	timed = regexp.MustCompile(`^\[[^\]]*\] (.*)$`)
	// typed matches a message type: <name>(<type>).
	typed = regexp.MustCompile(`^[a-z0-9_]+\(\d+\)$`)
	// untyped matches a message too short for a type.
	untyped = regexp.MustCompile(`^\d+-byte message without a type$`)
	// panicHeader matches the first line of a Rust panic, as Rust 1.91 and
	// later print it. The submatch is its location.
	panicHeader = regexp.MustCompile(`^thread '.*' \(\d+\) panicked at (.*):$`)
)

// match returns the text of the first rule whose prefix starts msg, followed by
// the rest of msg.
func match(rules []rule, msg string) (string, bool) {
	for _, r := range rules {
		if rest, ok := strings.CutPrefix(msg, r.prefix); ok {
			return r.text + rest, true
		}
	}
	return "", false
}

// messageType returns the type of a logged message, from its description:
// <name>(<type>), followed by ": <fields>" or " (undecodable)", if anything.
// Messages too short for a type are "untyped".
func messageType(desc string) (string, error) {
	if untyped.MatchString(desc) {
		return "untyped", nil
	}
	t, _, _ := strings.Cut(desc, ": ")
	t = strings.TrimSuffix(t, " (undecodable)")
	if !typed.MatchString(t) {
		return "", fmt.Errorf("unknown message description: %s", desc)
	}
	return t, nil
}

// parseLine returns what a line of a scenario log reports. It matches the start
// of the log message only, since messages can contain the target's text (e.g.,
// an error's data).
func parseLine(line string) (entry, error) {
	if m := panicHeader.FindStringSubmatch(line); m != nil {
		return entry{kind: panicked, text: m[1]}, nil
	}
	m := logRecord.FindStringSubmatch(line)
	if m == nil {
		return entry{}, nil
	}
	if text, ok := match(outcomes, m[1]); ok {
		return entry{kind: outcome, text: text}, nil
	}

	// The program's messages are timed; setup's aren't.
	m = timed.FindStringSubmatch(m[1])
	if m == nil {
		return entry{}, nil
	}
	msg := m[1]
	if desc, ok := strings.CutPrefix(msg, "sending "); ok {
		t, err := messageType(desc)
		if err != nil {
			return entry{}, err
		}
		return entry{kind: sent, text: t}, nil
	}
	if desc, ok := strings.CutPrefix(msg, "received "); ok {
		t, err := messageType(desc)
		if err != nil {
			return entry{}, err
		}
		// Only channel_id's hex comes before an error's data.
		_, data, _ := strings.Cut(desc, "data=")
		return entry{kind: received, text: t, data: data}, nil
	}
	if strings.HasPrefix(msg, "peer error (parked: ") {
		return entry{kind: peerError}, nil
	}
	if text, ok := match(executions, msg); ok {
		return entry{kind: execution, text: text}, nil
	}
	return entry{}, nil
}

// A tally counts message types in order of first appearance.
type tally struct {
	types  []string
	counts map[string]int
}

func (t *tally) add(typ string) {
	if t.counts == nil {
		t.counts = make(map[string]int)
	}
	if t.counts[typ] == 0 {
		t.types = append(t.types, typ)
	}
	t.counts[typ]++
}

// String returns the types and counts as <type>=<count>, separated by spaces.
func (t tally) String() string {
	var b strings.Builder
	for i, typ := range t.types {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%s=%d", typ, t.counts[typ])
	}
	return b.String()
}

// A summary is one replay's row.
type summary struct {
	outcome, execution string
	sent, received     tally
}

// summarize reads a scenario log into its summary.
func summarize(r io.Reader) (summary, error) {
	s := summary{outcome: "no result"}
	errorData := ""  // the data of the last error received
	inPanic := false // whether a panic's message is next
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 64<<20)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if inPanic {
			s.outcome += ": " + line
			inPanic = false
			continue
		}
		e, err := parseLine(line)
		if err != nil {
			return summary{}, fmt.Errorf("line %d: %w", n, err)
		}
		switch e.kind {
		case sent:
			s.sent.add(e.text)
		case received:
			s.received.add(e.text)
			if e.text == "error(17)" {
				errorData = e.data
			}
		case execution:
			s.execution = e.text
		case peerError:
			if errorData == "" {
				return summary{}, fmt.Errorf("line %d: peer error, but no error data received", n)
			}
			s.execution = "peer error: " + errorData
		case outcome:
			s.outcome = e.text
		case panicked:
			s.outcome = "panic: " + e.text
			inPanic = true
		}
	}
	if err := sc.Err(); err != nil {
		return summary{}, err
	}
	// Every way of execution that lets a replay pass is logged.
	if s.outcome == "ok" && s.execution == "" {
		return summary{}, errors.New("replay passed, but how execution ended isn't logged")
	}
	return s, nil
}

func summarizeFile(path string) (summary, error) {
	f, err := os.Open(path)
	if err != nil {
		return summary{}, err
	}
	defer f.Close()
	s, err := summarize(f)
	if err != nil {
		return summary{}, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// field makes s fit in one TSV field. s comes from one log line, so only tabs
// need replacing.
func field(s string) string {
	return strings.ReplaceAll(s, "\t", " ")
}

// run writes the summaries of the logs at paths to out as TSV. It writes
// nothing if a log can't be summarized.
func run(paths []string, out io.Writer) error {
	var b bytes.Buffer
	b.WriteString("input\toutcome\texecution\tsent\treceived\n")
	for _, path := range paths {
		s, err := summarizeFile(path)
		if err != nil {
			return err
		}
		input := filepath.Base(filepath.Dir(filepath.Clean(path)))
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\n", input, field(s.outcome),
			field(s.execution), s.sent, s.received)
	}
	_, err := b.WriteTo(out)
	return err
}

func main() {
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: scenariosummary <scenario log>...")
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(flag.Args(), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "scenariosummary:", err)
		os.Exit(1)
	}
}
