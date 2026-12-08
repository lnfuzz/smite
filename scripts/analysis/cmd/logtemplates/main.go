// logtemplates reduces the logs from many replayed fuzz inputs to one row per
// distinct message template.
//
// Usage:
//
//	logtemplates -format lnd|smite [-baseline <file>] <file>...
//
// Logs are reduced by:
//
//  1. Folding multi-line logs into the same record.
//  2. Extracting a template from each record by replacing arbitrary values in
//     the message with placeholders (see below).
//  3. Combining records with the same log level, subsystem, and template into
//     one row with summary statistics.
//
// Placeholders:
//
//   - hex strings of 16 or more characters, except decimal numbers: <hex>
//   - words with 16 or more characters and 4 or more digits: <id>
//   - words starting with digits: <n>
//   - multi-line hex dumps: <hexdump>
//
// Rows are then written to stdout in TSV format, sorted by descending count.
// Each row contains the log level, subsystem, record count, number of inputs,
// baseline count, template, and an example input with its raw record. Input
// names are taken from the log file's parent directory, so
// inputs/<name>/lnd.log yields <name>.
//
// Currently only smite and LND log formats are supported.
package main

import (
	"bufio"
	"cmp"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// formats maps a format name to the regex matching the first line of a record.
// Submatches are the level, the subsystem, and the message.
var formats = map[string]*regexp.Regexp{
	// 2026-11-16 14:24:00.123 [INF] PEER: message
	"lnd": regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+ \[([A-Z]+)\] (\S+): (.*)$`),
	// DEBUG [smite_scenarios::executor] message
	"smite": regexp.MustCompile(`^(ERROR|WARN|INFO|DEBUG|TRACE) *\[([^\]]*)\] (.*)$`),
}

// maxExample bounds the length of the example record in the output.
const maxExample = 1000

var (
	word = regexp.MustCompile(`[\p{L}\p{N}_]+`)
	// hexDump matches a line of Go's hex.Dump output, which LND's spew dumps
	// of byte slices contain:
	// "00000000  30 44 02 20 7f 3a 3c 2d  50 d1 3d 3b 26 6e 5f 6b  |0D. .:<-P.=;&n_k|"
	hexDump = regexp.MustCompile(`^(\s*)[0-9a-f]{8}  [0-9a-f ]+\|.*\|$`)
)

func isHex(s string) bool {
	for _, r := range s {
		if !unicode.Is(unicode.ASCII_Hex_Digit, r) {
			return false
		}
	}
	return true
}

func countDigits(s string) int {
	n := 0
	for _, r := range s {
		if unicode.IsDigit(r) {
			n++
		}
	}
	return n
}

// template replaces the variable parts of a message with placeholders.
func template(msg string) string {
	// Collapse each run of hex dump lines into one placeholder line.
	lines := strings.Split(msg, "\n")
	out := lines[:0]
	inDump := false
	for _, l := range lines {
		m := hexDump.FindStringSubmatch(l)
		if m == nil {
			out = append(out, l)
		} else if !inDump {
			out = append(out, m[1]+"<hexdump>")
		}
		inDump = m != nil
	}
	msg = strings.Join(out, "\n")

	return word.ReplaceAllStringFunc(msg, func(w string) string {
		first, _ := utf8.DecodeRuneInString(w)
		switch {
		case countDigits(w) == len(w):
			return "<n>"
		case len(w) >= 16 && isHex(w):
			return "<hex>"
		case len(w) >= 16 && countDigits(w) >= 4:
			// Addresses and other encoded identifiers, e.g. bech32.
			return "<id>"
		case unicode.IsDigit(first):
			return "<n>"
		}
		return w
	})
}

// escape makes s fit in one TSV field of valid UTF-8. Logs can contain raw
// bytes from peers (e.g. a node announcement's hostname), so control
// characters and invalid UTF-8 become \xNN.
func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case (r == utf8.RuneError && size == 1) || unicode.IsControl(r):
			for _, c := range []byte(s[i : i+size]) {
				fmt.Fprintf(&b, `\x%02x`, c)
			}
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

type record struct {
	level, subsystem, msg, raw string
}

// readRecords parses a log file into records, folding continuation lines into
// the preceding record, and applying fn to each record.
func readRecords(path string, re *regexp.Regexp, fn func(record)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var cur *record
	var rest strings.Builder // cur's continuation lines, each after a newline
	flush := func() {
		if cur != nil {
			cur.msg += rest.String()
			cur.raw += rest.String()
			fn(*cur)
			cur = nil
			rest.Reset()
		}
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		line := sc.Text()
		if m := re.FindStringSubmatch(line); m != nil {
			flush()
			cur = &record{level: m[1], subsystem: m[2], msg: m[3], raw: line}
			continue
		}
		if cur == nil {
			cur = &record{msg: line, raw: line}
			continue
		}
		rest.WriteString("\n" + line)
	}
	flush()
	return sc.Err()
}

type key struct {
	level, subsystem, template string
}

type stats struct {
	count, baseline int
	inputs          map[string]bool
	exampleInput    string
	example         string
}

// run reads the baseline log, if any, and the inputs' logs, and writes their
// templates to out as TSV.
func run(re *regexp.Regexp, baseline string, files []string, out io.Writer) error {
	all := make(map[key]*stats)
	get := func(r record) *stats {
		k := key{r.level, r.subsystem, template(r.msg)}
		s := all[k]
		if s == nil {
			s = &stats{inputs: make(map[string]bool)}
			all[k] = s
		}
		return s
	}

	if baseline != "" {
		err := readRecords(baseline, re, func(r record) { get(r).baseline++ })
		if err != nil {
			return err
		}
	}

	files = slices.Clone(files)
	slices.Sort(files)
	for _, path := range files {
		input := filepath.Base(filepath.Dir(filepath.Clean(path)))
		err := readRecords(path, re, func(r record) {
			s := get(r)
			s.count++
			s.inputs[input] = true
			if s.exampleInput == "" {
				s.exampleInput = input
				s.example = r.raw
			}
		})
		if err != nil {
			return err
		}
	}

	keys := slices.SortedFunc(maps.Keys(all), func(a, b key) int {
		return cmp.Or(
			cmp.Compare(all[b].count, all[a].count),
			cmp.Compare(a.template, b.template),
			cmp.Compare(a.level, b.level),
			cmp.Compare(a.subsystem, b.subsystem),
		)
	})

	w := bufio.NewWriter(out)
	fmt.Fprintf(w, "level\tsubsystem\tcount\tinputs\tbaseline_count\ttemplate\texample_input\texample\n")
	for _, k := range keys {
		s := all[k]
		example := s.example
		if len(example) > maxExample {
			example = example[:maxExample] + "..."
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%s\t%s\t%s\n", k.level, escape(k.subsystem),
			s.count, len(s.inputs), s.baseline, escape(k.template), s.exampleInput,
			escape(example))
	}
	return w.Flush()
}

func main() {
	format := flag.String("format", "", "log format: lnd or smite")
	baseline := flag.String("baseline", "", "log of the baseline replay")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: logtemplates -format lnd|smite [-baseline <file>] <file>...")
		flag.PrintDefaults()
	}
	flag.Parse()
	re, ok := formats[*format]
	if !ok || flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(re, *baseline, flag.Args(), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "logtemplates:", err)
		os.Exit(1)
	}
}
