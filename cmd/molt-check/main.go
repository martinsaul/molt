// Command molt-check exercises the public update path exactly as an app
// would: fetch + verify the signed manifest, optionally download + verify
// the payload. Useful for publishers to confirm a release end to end.
//
//	molt-check -pkg myapp -channel stable -platform linux-amd64 -build 0 -key <b64> [-download DIR]
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/martinsaul/molt/client"
)

func main() {
	pkg := flag.String("pkg", "", "package")
	channel := flag.String("channel", "stable", "channel")
	platform := flag.String("platform", "", "platform (default: this machine)")
	build := flag.Int64("build", 0, "installed build to compare against")
	key := flag.String("key", "", "trusted Ed25519 public key (base64)")
	base := flag.String("base", "", "public Molt base URL (required)")
	dir := flag.String("download", "", "download and verify the payload into this dir")
	flag.Parse()

	pub, err := client.ParsePublicKey(*key)
	if err != nil {
		fail(err)
	}
	c := &client.Client{BaseURL: *base, Package: *pkg, Channel: *channel, Platform: *platform,
		Version: "molt-check", Build: *build, Keys: []ed25519.PublicKey{pub}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	u, err := c.Check(ctx)
	if err != nil {
		fail(err)
	}
	if u == nil {
		fmt.Println("up to date")
		return
	}
	out, _ := json.MarshalIndent(u, "", "  ")
	fmt.Println(string(out))
	if *dir != "" {
		path, err := c.Download(ctx, u.Payload, *dir)
		if err != nil {
			fail(err)
		}
		fmt.Println("verified:", path)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "molt-check:", err)
	os.Exit(1)
}
