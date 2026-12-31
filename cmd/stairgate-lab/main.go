// Command stairgate-lab is the synthetic outside world of the test laboratory.
// It runs in containers on an internal Docker network, serves a scripted model
// endpoint and controlled network services, and records every contact.
//
// The query interface is a unix socket inside the container, reached with
// "docker exec". Neither a worker nor a gateway has a path to it.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

const adminSocket = "/run/admin.sock"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "stairgate-lab:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "serve":
			f := flag.NewFlagSet("serve", flag.ContinueOnError)
			role := f.String("role", "service", "name reported in answers and records")
			if err := f.Parse(args[1:]); err != nil {
				return err
			}
			return newServer(*role).serve()
		case "admin":
			if len(args) == 2 {
				return admin(args[1])
			}
		}
	}
	return fmt.Errorf("usage: stairgate-lab serve --role ROLE | admin records|grep|scenario|reset")
}

// admin relays stdin to the server's query socket and prints the answer.
func admin(verb string) error {
	body, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	c := http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", adminSocket)
		}}}
	resp, err := c.Post("http://lab/"+verb, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%s: %s", resp.Status, b)
	}
	_, err = io.Copy(os.Stdout, resp.Body)
	return err
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
