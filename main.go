package main

import (
	"context"
	"flag"
	"log"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("trex: ")

	var serverFlag string
	var sessionFlag string
	flag.StringVar(&serverFlag, "server", "", "rex server address (e.g. apollo.tail.zoef.net)")
	flag.StringVar(&serverFlag, "S", "", "shorthand for --server")
	flag.StringVar(&sessionFlag, "session", "", "session label or ID to attach to")
	flag.StringVar(&sessionFlag, "s", "", "shorthand for --session")
	flag.Parse()

	target, err := resolveServerTarget(serverFlag)
	if err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	dialCtx, dialCancel := context.WithTimeout(ctx, 15*time.Second)
	client, err := Dial(dialCtx, target)
	dialCancel()
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	if err := client.Run(ctx, sessionFlag); err != nil {
		log.Fatal(err)
	}
}
