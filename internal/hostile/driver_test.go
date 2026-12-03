package hostile

import (
	"context"
	"testing"
	"time"

	"github.com/kanywst/mustbreak/internal/listen"
)

// A command that leaves a child behind must still end at its timeout.
func TestCommandKillsTheGroup(t *testing.T) {
	l, err := listen.Start("127.0.0.1:0", false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	s := New(l)
	start := time.Now()
	o := Command{Line: "sleep 20 & wait", Timeout: 500 * time.Millisecond}.Connect(context.Background(), s)
	if o.OK || time.Since(start) > 5*time.Second {
		t.Fatalf("took %s, outcome %+v", time.Since(start), o)
	}
	o = Command{Line: "echo hello {url}"}.Connect(context.Background(), s)
	if !o.OK || o.Output != "hello "+s.MCPURL()+"\n" {
		t.Fatalf("%+v", o)
	}
}
