package main

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

const question = "\x08internet\x07fixture\x04test\x00\x00\x01\x00\x01"

func probeDNS(address string) {
	socket, err := net.DialTimeout("udp4", address, time.Second)
	if err != nil {
		log.Fatal(err)
	}
	defer socket.Close()
	if err := socket.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		log.Fatal(err)
	}
	query := append([]byte{12, 34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, question...)
	if _, err := socket.Write(query); err != nil {
		log.Fatal(err)
	}
	reply := make([]byte, 512)
	size, err := socket.Read(reply)
	if err != nil {
		log.Fatal(err)
	}
	if size < 12 || !bytes.Equal(reply[:2], query[:2]) || !bytes.HasSuffix(reply[:size], []byte{198, 19, 34, 99}) {
		log.Fatal("unexpected DNS response")
	}
}

func serveDNS(address string) {
	socket, err := net.ListenPacket("udp4", address)
	if err != nil {
		log.Fatal(err)
	}
	defer socket.Close()

	buffer := make([]byte, 4096)
	for {
		size, source, err := socket.ReadFrom(buffer)
		if err != nil {
			log.Fatal(err)
		}
		if size < 12+len(question) || string(buffer[12:12+len(question)]) != question {
			continue
		}
		reply := []byte{buffer[0], buffer[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
		reply = append(reply, question...)
		reply = append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 198, 19, 34, 99)
		if _, err := socket.WriteTo(reply, source); err != nil {
			log.Print(err)
		}
	}
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "dns" {
		probeDNS(os.Args[2])
		return
	}
	public := os.Args[3]
	brokerAddress := os.Args[4]
	endpoint := os.Args[5]
	expiry := os.Args[6]
	mock := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer disposable-access-token" {
			http.Error(w, "missing fixture authentication", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/vpn/v2":
			fmt.Fprintln(w, "{\"Code\":1000,\"VPN\":{\"MaxTier\":2}}")
		case "/vpn/v1/logicals":
			fmt.Fprintf(w, `{"Code":1000,"LogicalServers":[{"Name":"CH#1","ExitCountry":"CH","Tier":2,"Status":1,"Servers":[{"EntryIP":%q,"X25519PublicKey":%q,"Status":1}]}]}`, endpoint, public)
		case "/vpn/v1/certificate":
			value, err := os.ReadFile(expiry)
			if err != nil {
				http.Error(w, "no deadline", 500)
				return
			}
			fmt.Fprintf(w, `{"Code":1000,"ExpirationTime":%s}`, strings.TrimSpace(string(value)))
		default:
			http.NotFound(w, r)
		}
	})
	go serveDNS("10.2.0.1:53")
	go serveDNS(brokerAddress + ":53")
	go func() { log.Fatal(http.ListenAndServe("127.0.0.1:13685", mock)) }()
	target, err := url.Parse("http://127.0.0.1:13686")
	if err != nil {
		log.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	log.Fatal(http.ListenAndServeTLS(brokerAddress+":13687", os.Args[1], os.Args[2], proxy))
}
