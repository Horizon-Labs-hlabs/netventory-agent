// Command ouigen regenerates the embedded IEEE OUI (MA-L) vendor table used
// by the netscan collector:
//
//	go run ./tools/ouigen
//	go run ./tools/ouigen -in oui.csv   # from a local copy
//
// Output: internal/collector/netscan/oui/oui.txt.gz with one "AABBCC\tVendor"
// line per assignment, sorted. The file is checked in so builds need no
// network access.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const defaultURL = "https://standards-oui.ieee.org/oui/oui.csv"

var hex6 = regexp.MustCompile(`^[0-9A-F]{6}$`)

func main() {
	in := flag.String("in", "", "local oui.csv (default: download from IEEE)")
	src := flag.String("url", defaultURL, "download URL")
	out := flag.String("out", "internal/collector/netscan/oui/oui.txt.gz", "output file")
	flag.Parse()
	if err := run(*in, *src, *out); err != nil {
		fmt.Fprintln(os.Stderr, "ouigen:", err)
		os.Exit(1)
	}
}

func run(in, src, out string) error {
	var r io.Reader
	if in != "" {
		f, err := os.Open(in) //nolint:gosec // developer tool, path given on the command line
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		r = f
	} else {
		c := &http.Client{Timeout: 2 * time.Minute}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, src, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "netventory-agent-ouigen/1")
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("download: HTTP %d", resp.StatusCode)
		}
		r = io.LimitReader(resp.Body, 64<<20)
	}
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	entries := map[string]string{}
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if len(rec) < 3 || rec[0] != "MA-L" {
			continue
		}
		p := strings.ToUpper(strings.TrimSpace(rec[1]))
		name := clean(rec[2])
		if !hex6.MatchString(p) || name == "" {
			continue
		}
		entries[p] = name
	}
	if len(entries) < 10000 {
		return fmt.Errorf("only %d entries parsed; refusing to write a truncated table", len(entries))
	}
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zw.ModTime = time.Time{} // reproducible output
	for _, k := range keys {
		_, _ = fmt.Fprintf(zw, "%s\t%s\n", k, entries[k])
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := os.WriteFile(out, buf.Bytes(), 0o644); err != nil { //nolint:gosec // checked-in data file
		return err
	}
	fmt.Printf("wrote %d entries to %s (%d bytes)\n", len(keys), out, buf.Len())
	return nil
}

// clean keeps vendor names single-line, printable and reasonably short.
func clean(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	var b strings.Builder
	for _, r := range s {
		if r >= ' ' && r != 0x7f && r != '\t' {
			b.WriteRune(r)
		}
	}
	out := []rune(b.String())
	if len(out) > 100 {
		out = out[:100]
	}
	return strings.TrimSpace(string(out))
}
