package containers

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Snapshot uses a fixed GET over an explicitly selected Unix socket. No redirect or proxy handling.
func Snapshot(ctx context.Context, socket string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return nil, errors.New("Docker requires an absolute local socket path")
	}
	st, e := os.Lstat(socket)
	if e != nil {
		return nil, e
	}
	if st.Mode()&os.ModeSocket == 0 {
		return nil, errors.New("Docker path is not a socket")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, e := new(net.Dialer).DialContext(ctx, "unix", socket)
	if e != nil {
		return nil, e
	}
	defer c.Close()
	return inventory(ctx, c, limit)
}
func inventory(ctx context.Context, c net.Conn, limit int64) ([]byte, error) {
	var e error
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if e = c.SetDeadline(deadline); e != nil {
			return nil, e
		}
	}
	req, e := http.NewRequestWithContext(ctx, "GET", "http://localhost/v1.44/containers/json?all=1", nil)
	if e != nil {
		return nil, e
	}
	if e = req.Write(c); e != nil {
		return nil, e
	}
	limit = min(limit, 8<<20)
	rsp, e := http.ReadResponse(bufio.NewReader(io.LimitReader(c, limit+65536)), req)
	if e != nil {
		return nil, e
	}
	defer rsp.Body.Close()
	if rsp.StatusCode != 200 {
		return nil, fmt.Errorf("Docker inventory status %d", rsp.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(rsp.Body, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("Docker snapshot limit")
	}
	return b, e
}
