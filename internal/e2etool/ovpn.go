package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/irisariuan/snake-core/ovpn"
)

// echoServer answers every TCP connection with what it receives.
func echoServer(addr string) {
	ln, err := net.Listen("tcp", addr)
	must(err)
	fmt.Println("ready")
	for {
		c, err := ln.Accept()
		must(err)
		go func() {
			defer c.Close()
			io.Copy(c, c)
		}()
	}
}

// ovpnEcho opens an OpenVPN tunnel from the profile in a file and sends
// text to an echo server inside the tunnel: the whole OpenVPN client
// (the library, its TLS, the network stack on top) on whatever system
// this program was built for. No interface in the system is needed, so
// it runs without root, also in an Android shell.
func ovpnEcho(profileFile, user, password, echoAddr string) {
	if !ovpn.Available {
		must(fmt.Errorf("this program was built without OpenVPN"))
	}
	profile, err := os.ReadFile(profileFile)
	must(err)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	t, err := ovpn.Open(ctx, string(profile), ovpn.Options{Username: user, Password: password,
		Logf: func(f string, a ...any) { fmt.Fprintf(os.Stderr, "ovpn: "+f+"\n", a...) }})
	must(err)
	defer t.Close()
	fmt.Println("connected")
	c, err := t.DialContext(ctx, "tcp", echoAddr)
	must(err)
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	// More than one packet, so the data channel really carries a stream.
	msg := make([]byte, 200_000)
	for i := range msg {
		msg[i] = byte('a' + i%26)
	}
	go func() {
		c.Write(msg)
	}()
	got := make([]byte, len(msg))
	_, err = io.ReadFull(c, got)
	must(err)
	if string(got) != string(msg) {
		must(fmt.Errorf("the echo differs"))
	}
	fmt.Printf("echo ok %d bytes\n", len(got))
}
