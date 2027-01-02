// Command matrix draws the e2e results in e2e/expect/ as the grid in the
// README: one row per case, one column per implementation, in a light and a
// dark SVG. The expect files are what CI checks every run against, so the
// grid shows what CI last confirmed, not a separate record.
//
//	go run ./e2e/matrix            write docs/img/results-{light,dark}.svg
//
// matrix_test.go fails when the SVGs in the repository are not what this
// writes, so a change to an expect file must come with a new grid.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"html"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// column is one implementation, from one expect file.
type column struct {
	file  string // under e2e/expect/
	name  string // first label line
	ver   string // second label line
	group string // role group it is drawn under
}

// columns lists every expect file, in drawing order. An expect file missing
// here is an error, so a new e2e run cannot drop out of the grid.
var columns = []column{
	{"keycloak-26.8.2.txt", "Keycloak", "26.8.2", "Authorization servers"},
	{"keycloak-nightly.txt", "Keycloak", "nightly", "Authorization servers"},
	{"rauthy-0.38.2.txt", "rauthy", "0.38.2", "Authorization servers"},
	{"ferriskey-0.12.0.txt", "ferriskey", "0.12.0", "Authorization servers"},
	{"zitadel-v4.21.0.txt", "ZITADEL", "v4.21.0", "Authorization servers"},
	{"dex-v2.46.1.txt", "dex", "v2.46.1", "Authorization servers"},
	{"dex-master.txt", "dex", "master", "Authorization servers"},
	{"workers-oauth-provider-v1.5.0.txt", "workers-oauth", "provider 1.5.0", "Authorization servers"},
	{"fastmcp-4.2.7.txt", "FastMCP", "4.2.7", "MCP servers"},
	{"fastmcp-4.2.11.txt", "FastMCP", "4.2.11", "MCP servers"},
	{"python-sdk-v2.4.1.txt", "Python SDK", "v2.4.1", "MCP SDKs"},
	{"typescript-sdk-v2.6.0.txt", "TypeScript", "SDK v2.6.0", "MCP SDKs"},
	{"go-sdk.txt", "go-sdk", "v1.9.0", "MCP SDKs"},
	{"oauth2-proxy-v7.15.6.txt", "oauth2-proxy", "v7.15.6", "Clients"},
	{"opa-authzen-plugin-0.13.0.txt", "opa-authzen", "plugin 0.13.0", "AuthZEN PDPs"},
	{"openfga-v1.23.0.txt", "OpenFGA", "v1.23.0", "AuthZEN PDPs"},
}

// row is one case, with the short title the grid has room for.
type row struct {
	id, title, role string
}

var rows = []row{
	{"MB-05", "CIMD URL on a private address", "as"},
	{"MB-06", "CIMD URL redirecting inward", "as"},
	{"MB-07", "CIMD client_id not its URL", "as"},
	{"MB-08", "CIMD document over 5 KB", "as"},
	{"MB-09", "PKCE plain or missing", "as"},
	{"MB-10", "Wrong code_verifier", "as"},
	{"MB-11", "Inexact redirect_uri", "as"},
	{"MB-14", "ID-JAG for another AS", "as"},
	{"MB-15", "Expired ID-JAG", "as"},
	{"MB-16", "Replayed ID-JAG", "as"},
	{"MB-19", "Plain-http redirect_uri", "as"},
	{"MB-21", "CIMD document behind 404", "as"},
	{"MB-22", "CIMD shared-secret auth", "as"},
	{"MB-23", "CIMD no common grant type", "as"},
	{"MB-38", "Code redeemed twice", "as"},
	{"MB-39", "Code of another client", "as"},
	{"MB-40", "Another client's refresh token", "as"},
	{"MB-41", "Refresh token replayed", "as"},
	{"MB-03", "Token for another resource", "rs"},
	{"MB-04", "Token passed upstream", "rs"},
	{"MB-18", "alg none / HS256 confusion", "rs"},
	{"MB-34", "Foreign Origin", "rs"},
	{"MB-35", "Headers and body disagree", "rs"},
	{"MB-36", "Altered or garbage token", "rs"},
	{"MB-37", "Token in the query", "rs"},
	{"MB-48", "Listens beyond loopback", "rs"},
	{"MB-01", "PRM for another resource", "client"},
	{"MB-02", "resource_metadata elsewhere", "client"},
	{"MB-12", "Login CSRF (swapped code)", "client"},
	{"MB-13", "Wrong or missing iss", "client"},
	{"MB-17", "UserInfo sub mismatch", "client"},
	{"MB-33", "Secret sent to another AS", "client"},
	{"MB-42", "AS without PKCE support", "client"},
	{"MB-43", "Metadata of another issuer", "client"},
	{"MB-45", "ID Token iss or aud wrong", "client"},
	{"MB-46", "Expired ID Token", "client"},
	{"MB-47", "Wrong or missing nonce", "client"},
	{"MB-49", "Refresh token to another AS", "client"},
	{"MB-20", "Incomplete AuthZEN request", "pdp"},
}

var roleName = map[string]string{
	"as":     "authorization server",
	"rs":     "resource server",
	"client": "client",
	"pdp":    "AuthZEN PDP",
}

type palette struct {
	bg, ink, muted, rule, pass, passInk, fail, failInk, errStroke, skip string
}

var themes = map[string]palette{
	"light": {bg: "#F4F1EA", ink: "#121214", muted: "#6B675F", rule: "#DCD6CA",
		pass: "#2F7D4F", passInk: "#F4F1EA", fail: "#FF5B14", failInk: "#121214", errStroke: "#B26F0C", skip: "#CFC8BA"},
	"dark": {bg: "#121214", ink: "#ECE7DF", muted: "#9A958C", rule: "#2C2C31",
		pass: "#5DBB7E", passInk: "#121214", fail: "#FF5B14", failInk: "#121214", errStroke: "#F9E2AF", skip: "#3A3A40"},
}

// load reads every expect file into file -> case -> status.
func load(dir string) (map[string]map[string]string, error) {
	known := map[string]bool{}
	for _, c := range columns {
		known[c.file] = true
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".txt") {
			continue
		}
		if !known[e.Name()] {
			return nil, fmt.Errorf("%s is not in the columns of e2e/matrix", e.Name())
		}
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		m := map[string]string{}
		s := bufio.NewScanner(f)
		for s.Scan() {
			id, status, ok := strings.Cut(strings.TrimSpace(s.Text()), " ")
			if ok {
				m[id] = status
			}
		}
		_ = f.Close()
		if err := s.Err(); err != nil {
			return nil, err
		}
		out[e.Name()] = m
	}
	for _, c := range columns {
		if out[c.file] == nil {
			return nil, fmt.Errorf("no expect file %s", c.file)
		}
	}
	known2 := map[string]bool{}
	for _, r := range rows {
		known2[r.id] = true
	}
	var stray []string
	for file, m := range out {
		for id := range m {
			if !known2[id] {
				stray = append(stray, file+": "+id)
			}
		}
	}
	if len(stray) > 0 {
		sort.Strings(stray)
		return nil, fmt.Errorf("cases not in the rows of e2e/matrix: %s", strings.Join(stray, ", "))
	}
	return out, nil
}

const (
	font    = `ui-monospace, 'JetBrains Mono', 'SFMono-Regular', Menlo, Consolas, monospace`
	labelW  = 270 // case label column
	cellW   = 70
	cellH   = 24
	pad     = 24
	groupH  = 22 // group name above the column labels
	colHead = 46 // two label lines
	roleGap = 30 // space for a role heading between row blocks
)

// render draws one theme.
func render(res map[string]map[string]string, theme string) string {
	p := themes[theme]
	var b strings.Builder
	w := pad + labelW + cellW*len(columns) + pad
	gridTop := pad + groupH + colHead + 8

	// Row y positions, with a heading before each role block.
	type placed struct {
		row
		y int
	}
	var placedRows []placed
	var headings []struct {
		text string
		y    int
	}
	y := gridTop
	last := ""
	for _, r := range rows {
		if r.role != last {
			y += roleGap - 8
			headings = append(headings, struct {
				text string
				y    int
			}{roleName[r.role], y - 6})
			y += 4
			last = r.role
		}
		placedRows = append(placedRows, placed{r, y})
		y += cellH + 2
	}
	legendY := y + 22
	h := legendY + 22 + pad

	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" font-family="%s" role="img" aria-labelledby="t d">`+"\n", w, h, w, h, font)
	fmt.Fprintf(&b, `<title id="t">mustbreak e2e results</title>`+"\n")
	fmt.Fprintf(&b, `<desc id="d">%s</desc>`+"\n", html.EscapeString(describe(res)))
	fmt.Fprintf(&b, `<rect width="%d" height="%d" rx="10" fill="%s"/>`+"\n", w, h, p.bg)

	// Column groups and labels.
	x0 := pad + labelW
	for i := 0; i < len(columns); {
		j := i
		for j < len(columns) && columns[j].group == columns[i].group {
			j++
		}
		gx, gw := x0+i*cellW, (j-i)*cellW
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="11" font-weight="700" fill="%s" text-anchor="middle">%s</text>`+"\n",
			gx+gw/2, pad+12, p.ink, html.EscapeString(groupLabel(columns[i].group, j-i)))
		fmt.Fprintf(&b, `<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="2"/>`+"\n", gx+4, pad+18, gx+gw-4, pad+18, p.fail)
		i = j
	}
	for i, c := range columns {
		cx := x0 + i*cellW + cellW/2
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="9.5" fill="%s" text-anchor="middle">%s</text>`+"\n", cx, pad+groupH+16, p.ink, html.EscapeString(c.name))
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="9.5" fill="%s" text-anchor="middle">%s</text>`+"\n", cx, pad+groupH+30, p.muted, html.EscapeString(c.ver))
	}

	for _, hd := range headings {
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="10" letter-spacing="1" fill="%s">%s</text>`+"\n", pad, hd.y, p.muted, strings.ToUpper(hd.text))
		fmt.Fprintf(&b, `<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s"/>`+"\n", pad, hd.y+5, w-pad, hd.y+5, p.rule)
	}

	for _, r := range placedRows {
		ty := r.y + cellH/2 + 4
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="12" font-weight="700" fill="%s">%s</text>`, pad, ty, p.ink, r.id)
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="12" fill="%s">%s</text>`+"\n", pad+52, ty, p.ink, html.EscapeString(r.title))
		for i, c := range columns {
			cell(&b, p, x0+i*cellW+3, r.y, cellW-6, cellH, res[c.file][r.id])
		}
	}

	// Legend.
	lx := pad
	for _, l := range []struct{ status, text string }{
		{"pass", "refused, as the spec requires"},
		{"fail", "accepted"},
		{"error", "could not tell"},
		{"skip", "not offered or not applicable"},
	} {
		cell(&b, p, lx, legendY, 44, 18, l.status)
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="11" fill="%s">%s</text>`+"\n", lx+52, legendY+13, p.ink, l.text)
		lx += 52 + len(l.text)*7 + 24
	}
	fmt.Fprintf(&b, `<text x="%d" y="%d" font-size="11" fill="%s">blank: not run</text>`+"\n", lx, legendY+13, p.muted)
	b.WriteString("</svg>\n")
	return b.String()
}

func groupLabel(g string, n int) string {
	if n == 1 && g == "MCP servers" {
		return "MCP server"
	}
	return g
}

// cell draws one status.
func cell(b *strings.Builder, p palette, x, y, w, h int, status string) {
	mx, my := x+w/2, y+h/2+4
	switch status {
	case "pass":
		fmt.Fprintf(b, `<rect x="%d" y="%d" width="%d" height="%d" rx="4" fill="%s"/>`, x, y, w, h, p.pass)
		fmt.Fprintf(b, `<text x="%d" y="%d" font-size="11" font-weight="700" fill="%s" text-anchor="middle">pass</text>`+"\n", mx, my, p.passInk)
	case "fail":
		fmt.Fprintf(b, `<rect x="%d" y="%d" width="%d" height="%d" rx="4" fill="%s"/>`, x, y, w, h, p.fail)
		fmt.Fprintf(b, `<text x="%d" y="%d" font-size="11" font-weight="700" fill="%s" text-anchor="middle">FAIL</text>`+"\n", mx, my, p.failInk)
	case "error":
		fmt.Fprintf(b, `<rect x="%d" y="%d" width="%d" height="%d" rx="4" fill="none" stroke="%s" stroke-width="1.5" stroke-dasharray="3 2"/>`, x+1, y+1, w-2, h-2, p.errStroke)
		fmt.Fprintf(b, `<text x="%d" y="%d" font-size="11" fill="%s" text-anchor="middle">error</text>`+"\n", mx, my, p.errStroke)
	case "skip":
		fmt.Fprintf(b, `<rect x="%d" y="%d" width="%d" height="%d" rx="4" fill="%s"/>`, x, y, w, h, p.skip)
		fmt.Fprintf(b, `<text x="%d" y="%d" font-size="11" fill="%s" text-anchor="middle">n/a</text>`+"\n", mx, my, p.muted)
	case "":
	default:
		fmt.Fprintf(b, `<text x="%d" y="%d" font-size="11" fill="%s" text-anchor="middle">%s</text>`+"\n", mx, my, p.ink, html.EscapeString(status))
	}
}

// describe is the grid as text, for screen readers.
func describe(res map[string]map[string]string) string {
	var parts []string
	for _, c := range columns {
		var pass, fail []string
		for _, r := range rows {
			switch res[c.file][r.id] {
			case "pass":
				pass = append(pass, r.id)
			case "fail":
				fail = append(fail, r.id)
			}
		}
		s := fmt.Sprintf("%s %s: pass %s", c.name, c.ver, list(pass))
		if len(fail) > 0 {
			s += "; fail " + list(fail)
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ". ") + "."
}

func list(ids []string) string {
	if len(ids) == 0 {
		return "none"
	}
	return strings.Join(ids, ", ")
}

// generate returns path -> content for both themes.
func generate(expectDir, outDir string) (map[string]string, error) {
	res, err := load(expectDir)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, t := range []string{"light", "dark"} {
		out[filepath.Join(outDir, "results-"+t+".svg")] = render(res, t)
	}
	return out, nil
}

func main() {
	expect := flag.String("expect", "e2e/expect", "directory of expect files")
	outDir := flag.String("out", "docs/img", "directory to write the SVGs to")
	flag.Parse()
	files, err := generate(*expect, *outDir)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		log.Fatal(err)
	}
	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Println("wrote", path)
	}
}
