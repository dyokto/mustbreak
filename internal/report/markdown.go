package report

import (
	"fmt"
	"strings"

	"github.com/dyokto/mustbreak/internal/check"
)

// CasesURL is where each case is described.
const CasesURL = "https://github.com/dyokto/mustbreak/blob/main/docs/cases.md"

// Markdown is the report as a page: what failed with the request and the
// answer behind it, then every case in a table. It is meant to be read
// without mustbreak at hand, on a job summary or in an issue.
func Markdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## mustbreak %s: %s %s\n\n", r.Version, r.Role, code(r.Target))
	fmt.Fprintf(&b, "%s: %d pass, %d fail, %d skip, %d error\n", count(len(r.Results)),
		r.Summary["pass"], r.Summary["fail"], r.Summary["skip"], r.Summary["error"])
	for _, s := range []struct {
		status check.Status
		title  string
	}{{check.Fail, "Failed"}, {check.Error, "Could not be checked"}} {
		if r.Summary[string(s.status)] == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n### %s\n", s.title)
		for _, c := range r.Results {
			if c.Status != s.status {
				continue
			}
			fmt.Fprintf(&b, "\n#### %s %s\n\n", c.ID, escape(c.Title))
			fmt.Fprintf(&b, "%s, %s.\n\n%s\n", escape(c.Spec), c.level(), escape(c.Detail))
			if len(c.Evidence) > 0 {
				lines := strings.Join(c.Evidence, "\n")
				f := fence(lines)
				fmt.Fprintf(&b, "\n%stext\n%s\n%s\n", f, lines, f)
			}
		}
	}
	b.WriteString("\n### All cases\n\n| Case | Result | Level | What was tried | Detail |\n| --- | --- | --- | --- | --- |\n")
	for _, c := range r.Results {
		fmt.Fprintf(&b, "| [%s](%s) | %s | %s | %s | %s |\n", c.ID, CasesURL, c.Status, c.level(), escape(c.Title), escape(c.Detail))
	}
	return b.String()
}

func (c JSONResult) level() string {
	if c.Undecided != "" {
		return "undecided"
	}
	return c.Level
}

// escape keeps text from a target from being read as Markdown or HTML, or
// from notifying the owner of an @name.
func escape(s string) string {
	return mdEscaper.Replace(strings.Join(strings.Fields(s), " "))
}

var mdEscaper = strings.NewReplacer("&", "&amp;", `\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "<", "&lt;", ">", "&gt;", "|", `\|`, "#", `\#`, "@", "@\u200b")

// code is an inline code span.
func code(s string) string {
	return "`" + strings.ReplaceAll(strings.Join(strings.Fields(s), " "), "`", "'") + "`"
}

// fence is longer than any run of backticks in s.
func fence(s string) string {
	f := "```"
	for strings.Contains(s, f) {
		f += "`"
	}
	return f
}
