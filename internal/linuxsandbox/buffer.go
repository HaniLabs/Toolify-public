package linuxsandbox

import "bytes"

// Keep the buffer private: embedding bytes.Buffer promotes ReadFrom, allowing
// io.Copy (and os/exec) to bypass the bounded Write method.
type cappedBuffer struct {
	buffer   bytes.Buffer
	limit    int
	exceeded bool
}

func (b *cappedBuffer) Len() int       { return b.buffer.Len() }
func (b *cappedBuffer) Bytes() []byte  { return b.buffer.Bytes() }
func (b *cappedBuffer) String() string { return b.buffer.String() }

func (b *cappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if n > b.limit-b.Len() {
		b.exceeded = true
		p = p[:b.limit-b.Len()]
	}
	_, _ = b.buffer.Write(p)
	return n, nil
}
