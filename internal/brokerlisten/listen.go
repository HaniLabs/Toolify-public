// Package brokerlisten owns the private transport endpoint of a workflow broker.
package brokerlisten

import (
	"net"
	"os"
	"path/filepath"
)

type Endpoint struct {
	net.Listener
	URL       string
	Host      string
	Socket    string
	directory string
}

// Open selects a loopback TCP listener or an exclusively owned Unix socket.
// The Unix path is created in a fresh 0700 directory, never at a caller path.
func Open(unix bool) (*Endpoint, error) {
	if !unix {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		return &Endpoint{Listener: l, URL: "http://" + l.Addr().String(), Host: l.Addr().String()}, nil
	}
	// Keep the name below sockaddr_un limits even on hosts with long TMPDIR.
	directory, err := os.MkdirTemp("/tmp", "workflow-broker-")
	if err != nil {
		return nil, err
	}
	socket := filepath.Join(directory, "broker.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		os.RemoveAll(directory)
		return nil, err
	}
	if err = os.Chmod(socket, 0600); err != nil {
		l.Close()
		os.RemoveAll(directory)
		return nil, err
	}
	return &Endpoint{Listener: l, URL: "http://workflow-broker", Host: "workflow-broker", Socket: socket, directory: directory}, nil
}

// Remove is called only after the server has closed and joined its handlers.
func (e *Endpoint) Remove() {
	if e.directory != "" {
		_ = os.RemoveAll(e.directory)
	}
}
