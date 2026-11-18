package csvx_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/gatework/motor/internal/platform/csvx"
)

func TestWrite_NeutralizesFormulas(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	if err := csvx.Write(&b, []string{"name"}, [][]string{{"=1+1"}, {"-cmd"}, {"plain"}}); err != nil {
		t.Fatal(err)
	}
	got := strings.TrimPrefix(b.String(), "\ufeff")
	want := "name\n'=1+1\n'-cmd\nplain\n"
	if got != want {
		t.Fatalf("Write() = %q, want %q", got, want)
	}
}
