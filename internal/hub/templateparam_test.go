package hub

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// WhatsApp refuses template parameters with newlines, tabs or runs of
// spaces; a multi-line command or question must still be delivered.
func TestTemplateParamIsOneLineAndValidUTF8(t *testing.T) {
	got := templateParam("cat <<EOF > a.txt\n\thola   mundo\nEOF", 400)
	if got != "cat <<EOF > a.txt hola mundo EOF" {
		t.Fatalf("not one line: %q", got)
	}
	long := strings.Repeat("ñ", 300) // 2 bytes each
	for n := 10; n < 20; n++ {
		if s := truncate(long, n); !utf8.ValidString(s) || len(s) > n {
			t.Fatalf("truncate(%d) = %q", n, s)
		}
	}
}
