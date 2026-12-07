//go:build kata_gcp_stdio_test

// SPDX-License-Identifier: Apache-2.0

package virtcontainers

import (
	"context"
	"io"

	kataclient "github.com/kata-containers/kata-containers/src/runtime/virtcontainers/pkg/agent/protocols/client"
	"github.com/kata-containers/kata-containers/src/runtime/virtcontainers/types"
)

// GCPOutputFixture attaches the normal sandbox I/O readers to a local test agent.
func GCPOutputFixture(socket, cid string) (io.Reader, io.Reader, func() error, error) {
	ctx := context.Background()
	client, err := kataclient.NewAgentClient(ctx, "remote://"+socket, 2)
	if err != nil {
		return nil, nil, nil, err
	}
	sandbox := &Sandbox{agent: &kataAgent{ctx: ctx, keepConn: true, client: client}}
	sandbox.state.State = types.StateRunning
	container := &Container{id: cid, sandbox: sandbox}
	container.state.State = types.StateRunning
	sandbox.containers = map[string]*Container{cid: container}
	_, stdout, stderr, err := sandbox.IOStream(cid, cid)
	if err != nil {
		client.Close()
		return nil, nil, nil, err
	}
	return stdout, stderr, client.Close, nil
}
