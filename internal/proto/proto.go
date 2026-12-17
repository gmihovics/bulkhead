// Package proto defines the wire protocol shared by the host daemon, the CLI
// and the in-guest agent.
//
// A connection starts with one length-prefixed JSON Request. For exec
// requests, the connection then carries a stream of frames in both
// directions until the agent sends an Exit frame and closes the connection.
package proto

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// vsock ports. The guest listens on AgentPort; the host listens on the others.
const (
	AgentPort  uint32 = 1024 // host -> guest: control and exec
	ProxyPort  uint32 = 1080 // guest -> host: HTTP(S) egress proxy
	ConfigPort uint32 = 1081 // guest -> host: boot-time GuestConfig
	TimePort   uint32 = 1082 // guest -> host: current host time (TimeInfo)

	// GuestProxyListen is where the agent exposes the egress proxy inside the
	// guest. It binds all interfaces so containers run by the in-guest dockerd
	// can reach it through the docker0 gateway.
	GuestProxyListen = "0.0.0.0:3128"
	GuestProxyURL    = "http://127.0.0.1:3128"
)

const maxMessage = 1 << 20

type Op string

const (
	OpPing     Op = "ping"
	OpExec     Op = "exec"
	OpShutdown Op = "shutdown"
	// OpTrust replaces the CA certificates the guest trusts (Request.Trust),
	// when the sandbox's proxy CA is reissued for new credential hosts.
	OpTrust Op = "trust"
)

// Trust is what the guest's trust store should hold besides its own CAs.
type Trust struct {
	// CACerts are PEM-encoded certificates to trust: the sandbox's proxy CA
	// first, then any guestTrustedCAs.
	CACerts []string `json:"caCerts"`
	// Remove are certificates to stop trusting, such as the CA earlier
	// versions shared between all sandboxes.
	Remove []string `json:"remove,omitempty"`
}

type Request struct {
	Op    Op        `json:"op"`
	Exec  *ExecSpec `json:"exec,omitempty"`
	Trust *Trust    `json:"trust,omitempty"`
}

type Response struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type ExecSpec struct {
	Argv []string `json:"argv,omitempty"` // empty: login shell
	Env  []string `json:"env,omitempty"`  // KEY=VALUE, layered over the guest default env
	Dir  string   `json:"dir,omitempty"`
	User string   `json:"user,omitempty"` // name or uid; empty: root
	TTY  bool     `json:"tty,omitempty"`
	Rows uint16   `json:"rows,omitempty"`
	Cols uint16   `json:"cols,omitempty"`
}

// TimeInfo is served by the host on TimePort. The guest has no network and
// so no NTP, and a VM's clock stops while its host sleeps; the agent uses
// this to keep the guest clock in step with the host.
type TimeInfo struct {
	UnixNano int64 `json:"unixNano"`
}

// GuestConfig is served by the host on ConfigPort when the guest boots.
type GuestConfig struct {
	Hostname string `json:"hostname"`
	// CACerts are PEM-encoded CA certificates, one per entry, that the guest
	// adds to its trust store: the egress proxy CA first, then any extras.
	CACerts []string `json:"caCerts,omitempty"`
	// RemoveCACerts are certificates to stop trusting (see Trust.Remove).
	RemoveCACerts []string `json:"removeCACerts,omitempty"`
	Env           []string `json:"env,omitempty"`
	WorkspaceTag  string   `json:"workspaceTag,omitempty"`
	WorkspacePath string   `json:"workspacePath,omitempty"`
	WorkDir       string   `json:"workDir,omitempty"`
	StartDocker   bool     `json:"startDocker,omitempty"`
}

func WriteJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxMessage {
		return errors.New("proto: message too large")
	}
	buf := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(buf, uint32(len(b)))
	copy(buf[4:], b)
	_, err = w.Write(buf)
	return err
}

func ReadJSON(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxMessage {
		return fmt.Errorf("proto: message of %d bytes exceeds limit", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

type FrameType byte

const (
	FrameStdin      FrameType = 1
	FrameStdout     FrameType = 2
	FrameStderr     FrameType = 3
	FrameResize     FrameType = 4 // rows uint16, cols uint16
	FrameCloseStdin FrameType = 5
	FrameExit       FrameType = 6 // code int32
	FrameError      FrameType = 7 // utf-8 message
)

// FrameWriter serializes frames from concurrent writers.
type FrameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func NewFrameWriter(w io.Writer) *FrameWriter { return &FrameWriter{w: w} }

func (f *FrameWriter) Write(t FrameType, data []byte) error {
	if len(data) > maxMessage {
		return errors.New("proto: frame too large")
	}
	buf := make([]byte, 5+len(data))
	buf[0] = byte(t)
	binary.BigEndian.PutUint32(buf[1:], uint32(len(data)))
	copy(buf[5:], data)
	f.mu.Lock()
	defer f.mu.Unlock()
	_, err := f.w.Write(buf)
	return err
}

// Stream returns an io.Writer that wraps each write in a frame of type t.
func (f *FrameWriter) Stream(t FrameType) io.Writer { return streamWriter{f, t} }

type streamWriter struct {
	f *FrameWriter
	t FrameType
}

func (s streamWriter) Write(p []byte) (int, error) {
	for off := 0; off < len(p); {
		end := min(off+32<<10, len(p))
		if err := s.f.Write(s.t, p[off:end]); err != nil {
			return off, err
		}
		off = end
	}
	return len(p), nil
}

func ReadFrame(r io.Reader) (FrameType, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > maxMessage {
		return 0, nil, fmt.Errorf("proto: frame of %d bytes exceeds limit", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, nil, err
	}
	return FrameType(hdr[0]), b, nil
}

func EncodeResize(rows, cols uint16) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint16(b, rows)
	binary.BigEndian.PutUint16(b[2:], cols)
	return b
}

func DecodeResize(b []byte) (rows, cols uint16, ok bool) {
	if len(b) != 4 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:]), true
}

func EncodeExit(code int) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(int32(code)))
	return b
}

func DecodeExit(b []byte) int {
	if len(b) != 4 {
		return 255
	}
	return int(int32(binary.BigEndian.Uint32(b)))
}
