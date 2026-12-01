//go:build darwin || linux

package tun

import "golang.org/x/sys/unix"

// closeRawDeviceFD 关闭一个裸 fd（仅 darwin/linux：fd 路径只在这两个平台上存在）。
func closeRawDeviceFD(fd int) error { return unix.Close(fd) }

// helper 传来的 fd 必须是非阻塞的：Go 只有在 fd 带 O_NONBLOCK 时才把 Read 交给
// netpoller，阻塞 fd 上的 Read 不会被 Close 唤醒，停止 TUN 会永久挂住。
func ensureNonblockFD(fd int) error { return unix.SetNonblock(fd, true) }
