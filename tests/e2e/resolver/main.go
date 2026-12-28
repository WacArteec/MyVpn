// Command resolver serves two isolated test zones over UDP and HTTP/2.
package main

import (
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func resolve(packet []byte, transport string) []byte {
	var msg dnsmessage.Message
	if err := msg.Unpack(packet); err != nil || len(msg.Questions) != 1 || msg.Response {
		return nil
	}
	q := msg.Questions[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	zone := os.Args[1]
	reply := dnsmessage.Message{Header: dnsmessage.Header{ID: msg.ID, Response: true, RecursionAvailable: true, RecursionDesired: msg.RecursionDesired}, Questions: msg.Questions}
	if name != zone && !strings.HasSuffix(name, "."+zone) {
		log.Printf("WRONG %s %s", name, transport)
		reply.RCode = dnsmessage.RCodeNameError
	} else {
		log.Printf("OK %s %s", name, transport)
		if q.Type == dnsmessage.TypeA {
			reply.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 2},
				Body:   &dnsmessage.AResource{A: [4]byte{172, 30, 251, 10}},
			}}
		}
	}
	data, err := reply.Pack()
	if err != nil {
		log.Fatal(err)
	}
	return data
}

func doh(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.Path != "/dns-query" || r.ProtoMajor != 2 {
		http.NotFound(w, r)
		return
	}
	packet, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		http.Error(w, "invalid query", 400)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(resolve(packet, "DoH"))
}

func main() {
	if os.Args[1] == "web.test" {
		srv := http.Server{Addr: ":443", Handler: http.HandlerFunc(doh), ReadHeaderTimeout: 5 * time.Second}
		go func() { log.Fatal(srv.ListenAndServeTLS("/dns.pem", "/dns.pem")) }()
	}
	conn, err := net.ListenPacket("udp4", ":53")
	if err != nil {
		log.Fatal(err)
	}
	buf := make([]byte, 4096)
	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			log.Fatal(err)
		}
		if response := resolve(buf[:n], "UDP"); response != nil {
			_, _ = conn.WriteTo(response, peer)
		}
	}
}
