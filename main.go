package main

import (
	"context"
	"log"
	"os"
	"time"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("rex: ")

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	serverInfo, err := ServerStatus()
	if err != nil {
		log.Fatalf("connection to rex server failed, is it running? (%v)", err)
		os.Exit(1)
	}

	client, err := Dial(ctx, serverInfo)
	if err != nil {
		log.Fatal(err)
		os.Exit(1)
	}
	defer client.Close()

	err = client.Run(ctx)
	if err != nil {
		log.Fatal(err)
		os.Exit(1)
	}
}
