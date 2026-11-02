package linuxsandbox

import (
	"io"
	"strings"
	"testing"
)

// Hide strings.Reader.WriteTo so io.Copy would select a promoted ReadFrom.
type readerOnly struct{ io.Reader }

func TestCappedBufferCopyCannotBypassLimit(t *testing.T) {
	for _, size := range []int{0, 8, 9, 4096} {
		b := &cappedBuffer{limit: 8}
		n, err := io.Copy(b, readerOnly{strings.NewReader(strings.Repeat("x", size))})
		if err != nil || n != int64(size) || b.Len() != min(size, 8) || b.exceeded != (size > 8) {
			t.Fatalf("size=%d copied=%d stored=%d exceeded=%v err=%v", size, n, b.Len(), b.exceeded, err)
		}
		if _, err := b.Write([]byte("more")); err != nil || b.Len() > 8 {
			t.Fatalf("subsequent writes escaped cap: %v", err)
		}
	}
}
