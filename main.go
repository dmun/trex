package main

import (
	"log"
	"os"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("rex: ")

	serverInfo, err := ServerStatus()
	if err != nil {
		log.Fatalf("connection to rex server failed, is it running? (%v)", err)
		os.Exit(1)
	}

	client, err := Dial(serverInfo)
	if err != nil {
		log.Fatal(err)
		os.Exit(1)
	}

	err = client.Run()
	if err != nil {
		log.Fatal(err)
		os.Exit(1)
	}
}
