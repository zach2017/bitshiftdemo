// Command keygen creates, replaces and revokes device keys.
package main

import (
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"bitshift/config"
)

func main() {
	log.SetFlags(0)
	dir := flag.String("dir", "keys", "folder for key files")
	offset := flag.Int("offset", 3, "random bytes before each real byte (used only when server.json is first created)")
	replace := flag.Bool("replace", false, "give an existing device a new key")
	remove := flag.Bool("remove", false, "revoke a device and delete its key files")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "usage: keygen [options] device-name")
		flag.PrintDefaults()
	}
	flag.Parse()
	name := flag.Arg(0)
	if flag.NArg() != 1 || !config.ValidName(name) {
		log.Fatal(`give one device name: 1-32 letters, digits, "-" or "_" (not "server"), after any options`)
	}

	check(os.MkdirAll(*dir, 0o700))
	serverPath := filepath.Join(*dir, "server.json")
	srv, err := config.LoadServer(serverPath)
	if errors.Is(err, fs.ErrNotExist) {
		srv = &config.Server{Layout: config.Layout{Offset: *offset, ShiftKey: random(16)}}
	} else {
		check(err)
	}
	if srv.Devices == nil {
		srv.Devices = map[string]config.Hex{}
	}
	_, err = srv.Codec() // checks the offset
	check(err)

	jsonPath, headerPath := filepath.Join(*dir, name+".json"), filepath.Join(*dir, name+".h")
	_, exists := srv.Devices[name]
	if *remove {
		if !exists {
			log.Fatalf("no device named %q", name)
		}
		delete(srv.Devices, name)
		check(config.SaveJSON(serverPath, srv))
		os.Remove(jsonPath)
		os.Remove(headerPath)
		fmt.Printf("revoked %s: new connections are refused; restart the server to drop one that is already open\n", name)
		return
	}
	if exists && !*replace {
		log.Fatalf("%q already exists; use -replace to give it a new key", name)
	}

	dev := &config.Device{Name: name, Key: random(config.KeySize), Layout: srv.Layout}
	srv.Devices[name] = dev.Key
	check(config.SaveJSON(jsonPath, dev))
	check(config.Save(headerPath, []byte(header(dev))))
	check(config.SaveJSON(serverPath, srv))
	fmt.Printf("%s  for the server\n%s  for the Go client\n%s  for an Arduino (copy it into the sketch folder as keys.h)\n",
		serverPath, jsonPath, headerPath)
}

func random(n int) []byte {
	b := make([]byte, n)
	_, err := rand.Read(b)
	check(err)
	return b
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func header(d *config.Device) string {
	array := func(b []byte) string {
		s := make([]string, len(b))
		for i, v := range b {
			s[i] = fmt.Sprintf("0x%02x", v)
		}
		return "{" + strings.Join(s, ",") + "}"
	}
	return fmt.Sprintf(`// SECRET: made by keygen for device %[1]q. Do not commit or share.
#pragma once
#include <stdint.h>
const char    BS_DEVICE[]      = %[1]q;
const uint8_t BS_KEY[32]       = %[2]s;
const uint8_t BS_SHIFT_KEY[%[3]d] = %[4]s;
const uint8_t BS_OFFSET        = %[5]d;
`, d.Name, array(d.Key), len(d.ShiftKey), array(d.ShiftKey), d.Offset)
}
