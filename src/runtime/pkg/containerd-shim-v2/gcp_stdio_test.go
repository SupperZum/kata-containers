//go:build kata_gcp_stdio_test

// SPDX-License-Identifier: Apache-2.0

package containerdshim

import (
	"bytes"
	"io"
	"os"
	"testing"

	vc "github.com/kata-containers/kata-containers/src/runtime/virtcontainers"
	"github.com/sirupsen/logrus"
)

type outputCapture struct {
	stdout, stderr bytes.Buffer
}

func (c *outputCapture) Stdin() io.ReadCloser { return nil }
func (c *outputCapture) Stdout() io.Writer    { return &c.stdout }
func (c *outputCapture) Stderr() io.Writer    { return &c.stderr }
func (c *outputCapture) Close() error         { return nil }

type observedReader struct {
	io.Reader
	end error
}

func (r *observedReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.end = err
	return n, err
}

// Build with go test -c -tags kata_gcp_stdio_test and pass the binary to the
// agent's app_streams_survive_idle_and_remove test in KATA_STDIO_TEST_SHIM.
func TestGcpOutputFixture(t *testing.T) {
	socket := os.Getenv("KATA_STDIO_SOCKET")
	if socket == "" {
		t.Skip("requires a running GCP stream fixture")
	}
	out, errOut, closeClient, err := vc.GCPOutputFixture(socket, os.Getenv("KATA_STDIO_CID"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeClient()
	stdout, stderr := &observedReader{Reader: out}, &observedReader{Reader: errOut}
	dst := &outputCapture{}
	ioCopy(logrus.NewEntry(logrus.New()), make(chan struct{}), make(chan struct{}), &ttyIO{io: dst}, nil, stdout, stderr)
	if os.Getenv("KATA_STDIO_REMOVE") == "1" {
		if stdout.end == nil || stderr.end == nil || dst.stdout.Len() != 0 || dst.stderr.Len() != 0 {
			t.Fatal("pending readers did not terminate cleanly on removal")
		}
		return
	}
	if dst.stdout.String() != "late-stdout\n" || dst.stderr.String() != "late-stderr\n" || stdout.end != io.EOF || stderr.end != io.EOF {
		t.Fatalf("stdout %q (%v), stderr %q (%v)", dst.stdout.String(), stdout.end, dst.stderr.String(), stderr.end)
	}
}
