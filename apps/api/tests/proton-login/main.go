// A loopback-only fake Proton service, using Proton's published SRP library for interoperability.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"

	srp "github.com/ProtonMail/go-srp"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: proton-login-fixture <signed modulus> <password|totp|bad-proof>")
	}
	modulus, err := os.ReadFile(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	mode := os.Args[2]
	salt, err := base64.StdEncoding.DecodeString("yKlc5/CvObfoiw==")
	if err != nil {
		log.Fatal(err)
	}
	auth, err := srp.NewAuthForVerifier([]byte("fixture-password"), string(modulus), salt)
	if err != nil {
		log.Fatal(err)
	}
	verifier, err := auth.GenerateVerifier(2048)
	if err != nil {
		log.Fatal(err)
	}
	var mu sync.Mutex
	var exchange *srp.Server
	var codeAccepted atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/info", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var err error
		exchange, err = srp.NewServerFromSigned(string(modulus), verifier, 2048)
		if err != nil {
			http.Error(w, "fixture could not start the exchange", 500)
			return
		}
		challenge, err := exchange.GenerateChallenge()
		if err != nil {
			http.Error(w, "fixture could not create a challenge", 500)
			return
		}
		respond(w, map[string]any{"Code": 1000, "Version": 4, "Modulus": string(modulus),
			"ServerEphemeral": challenge, "Salt": salt, "SRPSession": "fixture-exchange"})
	})
	mux.HandleFunc("POST /auth", func(w http.ResponseWriter, request *http.Request) {
		var auth struct {
			Username        string
			SRPSession      string
			ClientEphemeral []byte
			ClientProof     []byte
		}
		mu.Lock()
		defer mu.Unlock()
		if err := json.NewDecoder(request.Body).Decode(&auth); err != nil || exchange == nil ||
			auth.Username != "fixture-user" || auth.SRPSession != "fixture-exchange" {
			http.Error(w, "invalid fixture exchange", 400)
			return
		}
		proof, err := exchange.VerifyProofs(auth.ClientEphemeral, auth.ClientProof)
		exchange = nil
		if err != nil {
			http.Error(w, "fixture refused the client proof", 400)
			return
		}
		if mode == "bad-proof" {
			proof = []byte{0}
		}
		factor := 0
		if mode == "totp" {
			factor = 1
		}
		respond(w, map[string]any{"Code": 1000, "UID": "fixture-session", "PasswordMode": 1,
			"AccessToken": "fixture-access", "RefreshToken": "fixture-refresh", "ServerProof": proof,
			"2FA": map[string]int{"TOTP": factor}})
	})
	mux.HandleFunc("POST /auth/2fa", func(w http.ResponseWriter, request *http.Request) {
		var body struct{ TwoFactorCode string }
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil || mode != "totp" ||
			request.Header.Get("Authorization") != "Bearer fixture-access" || body.TwoFactorCode != "765432" {
			http.Error(w, "fixture refused the second factor", 400)
			return
		}
		codeAccepted.Store(true)
		respond(w, map[string]int{"Code": 1000})
	})
	mux.HandleFunc("GET /fixture/totp", func(w http.ResponseWriter, _ *http.Request) {
		if !codeAccepted.Load() {
			http.Error(w, "the client did not submit the code", 409)
			return
		}
		w.WriteHeader(204)
	})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("http://%s\n", listener.Addr())
	log.Fatal(http.Serve(listener, mux))
}

func respond(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(body); err != nil {
		log.Print("fixture could not write the response")
	}
}
