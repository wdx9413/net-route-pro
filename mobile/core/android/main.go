// A private app-owned socket transfers the VPN descriptor, never packet data.
package main

import (
	"fmt"
	"io"
	"net"
	"viaswitch/mobile/engine"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func descriptor() (int, error) {
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: "tun.sock", Net: "unix"})
	if err != nil {
		return 0, err
	}
	defer l.Close()
	l.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Println("waiting")
	c, err := l.AcceptUnix()
	if err != nil {
		return 0, err
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, syscall.CmsgSpace(4))
	_, n, _, _, err := c.ReadMsgUnix(make([]byte, 1), buf)
	if err == nil {
		messages, err := syscall.ParseSocketControlMessage(buf[:n])
		if err == nil && len(messages) == 1 {
			fds, err := syscall.ParseUnixRights(&messages[0])
			if err == nil && len(fds) == 1 {
				return fds[0], nil
			}
		}
	}
	return 0, syscall.EINVAL
}

func main() {
	if len(os.Args) != 2 {
		os.Exit(1)
	}
	if os.Args[1] == "list" {
		names, err := engine.Names("candidate.yaml")
		if err != nil {
			os.Exit(1)
		}
		fmt.Println(string(names))
		return
	}
	if os.Args[1] == "probe" {
		raw, err := engine.Probe("profile.yaml")
		if err != nil {
			os.Exit(1)
		}
		fmt.Println(string(raw))
		return
	}
	primary, backup, found := strings.Cut(os.Args[1], ":")
	if !found {
		backup = "-1"
	}
	b, err := strconv.Atoi(backup)
	if err != nil {
		os.Exit(1)
	}
	index, err := strconv.Atoi(primary)
	if err != nil {
		os.Exit(1)
	}
	dir, err := os.Getwd()
	if err != nil {
		os.Exit(1)
	}
	os.Remove("tun.sock")
	fd, err := descriptor()
	if err != nil || engine.Start(dir, index, fd, b) != nil {
		os.Exit(1)
	}
	fmt.Println("ready")
	io.Copy(io.Discard, os.Stdin)
	engine.Stop()
}
