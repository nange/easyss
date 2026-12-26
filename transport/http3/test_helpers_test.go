package http3

import "net"

type lifecycleAddrConn struct {
	net.Conn
	local net.Addr
}

func (c *lifecycleAddrConn) LocalAddr() net.Addr { return c.local }
