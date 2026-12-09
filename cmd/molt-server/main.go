// Command molt-server is the Molt update server. Two listeners: the public
// one (read-only: manifests, blobs) and the admin one (publish, channels).
//
//	molt-server                 run (configured by MOLT_* env)
//	molt-server keygen -out F   write a new Ed25519 seed to F (0600), print the public key
//	molt-server healthcheck     exit 0 if the public listener answers /healthz
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/martinsaul/molt/client"
	"github.com/martinsaul/molt/internal/server"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "keygen":
			exit(keygen(os.Args[2:]))
		case "healthcheck":
			exit(healthcheck())
		}
	}
	exit(run())
}

func exit(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "molt-server:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// jwtVerifier configures publisher auth from MOLT_JWT_JWKS_URL,
// MOLT_JWT_ISSUER and MOLT_JWT_AUDIENCE (default "molt").
func jwtVerifier() (*server.JWTVerifier, error) {
	jwks, issuer := os.Getenv("MOLT_JWT_JWKS_URL"), os.Getenv("MOLT_JWT_ISSUER")
	if jwks == "" {
		return nil, errors.New("MOLT_JWT_JWKS_URL is required")
	}
	if issuer == "" {
		return nil, errors.New("MOLT_JWT_ISSUER is required (the iss claim publisher tokens carry)")
	}
	aud := env("MOLT_JWT_AUDIENCE", "molt")
	return &server.JWTVerifier{JWKSURL: jwks, Issuer: issuer, Audience: aud}, nil
}

func run() error {
	dataDir := env("MOLT_DATA_DIR", "/data")
	keep, err := strconv.Atoi(env("MOLT_LOG_KEEP_DAYS", "30"))
	if err != nil || keep <= 0 {
		return errors.New("MOLT_LOG_KEEP_DAYS must be a positive integer")
	}
	// Logs go to stdout (docker logs) and to daily files on the data volume,
	// which survive redeploys.
	daily, err := server.NewDailyLog(filepath.Join(dataDir, "logs"), keep)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(io.MultiWriter(os.Stdout, daily), nil))
	keys, err := server.ParseSigningKeys(os.Getenv("MOLT_SIGNING_KEYS"))
	if err != nil {
		return fmt.Errorf("MOLT_SIGNING_KEYS: %w", err)
	}
	acl, err := server.ParseACL(os.Getenv("MOLT_ACL"), os.Getenv("MOLT_ADMINS"))
	if err != nil {
		return fmt.Errorf("MOLT_ACL: %w", err)
	}
	auth, err := jwtVerifier()
	if err != nil {
		return err
	}
	maxMB, err := strconv.ParseInt(env("MOLT_MAX_UPLOAD_MB", "1024"), 10, 64)
	if err != nil || maxMB <= 0 {
		return errors.New("MOLT_MAX_UPLOAD_MB must be a positive integer")
	}
	store, err := server.OpenStore(dataDir)
	if err != nil {
		return err
	}
	publicURL := os.Getenv("MOLT_PUBLIC_BASE_URL")
	if publicURL == "" {
		return errors.New("MOLT_PUBLIC_BASE_URL is required (the public URL clients use, for blob links)")
	}
	signer := server.NewSigner(keys, publicURL)
	srv := &server.Server{
		Store:     store,
		Signer:    signer,
		Auth:      auth,
		ACL:       acl,
		MaxUpload: maxMB << 20,
		Log:       log,
	}
	trusted, err := server.ParseTrustedProxies(os.Getenv("MOLT_TRUSTED_PROXIES"))
	if err != nil {
		return fmt.Errorf("MOLT_TRUSTED_PROXIES: %w", err)
	}
	clientIP := &server.ClientIPs{Trusted: trusted, Header: os.Getenv("MOLT_CLIENT_IP_HEADER")}
	srv.Reports = &server.Reports{Dir: filepath.Join(dataDir, "reports"), Store: store, ClientIP: clientIP, Log: log}
	go srv.Reports.RunPrune(make(chan struct{}))
	var hook *server.Hook
	if cfg := os.Getenv("MOLT_IMPORT_CONFIG"); cfg != "" {
		imp, err := newImporter(cfg, dataDir, store, signer, maxMB<<20, log)
		if err != nil {
			return fmt.Errorf("MOLT_IMPORT_CONFIG: %w", err)
		}
		srv.Import = imp
		ips := &server.GitHubIPs{HTTP: &http.Client{Timeout: 30 * time.Second}, Log: log}
		go ips.Run(context.Background())
		// Catch releases whose webhook never arrived, and retry failures daily.
		go imp.RunReconcile(context.Background(), 2*time.Minute, 6*time.Hour)
		hook = &server.Hook{Importer: imp, IPs: ips, ClientIP: clientIP, Log: log}
		for name := range imp.Config.Sources {
			src := imp.Config.Sources[name]
			log.Info("github import enabled", "source", name, "repo", src.Repo, "webhook", src.HookEnabled())
		}
	}
	for id := range signer.PublicKeys() {
		log.Info("signing key loaded", "keyId", id)
	}

	public := &http.Server{
		Addr: env("MOLT_PUBLIC_ADDR", ":8080"), Handler: srv.Public(),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second,
	}
	admin := &http.Server{
		Addr: env("MOLT_ADMIN_ADDR", ":8081"), Handler: srv.Admin(),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second,
	}
	// Internet-facing writes (GitHub webhook, failure reports) get their own
	// listener so the read-only public one stays GET-only.
	write := &http.Server{
		Addr: env("MOLT_HOOK_ADDR", ":8082"), Handler: srv.WriteHandler(hook),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second,
	}
	servers := []*http.Server{public, admin, write}
	errc := make(chan error, len(servers))
	for _, hs := range servers {
		go func(hs *http.Server) {
			log.Info("listening", "addr", hs.Addr)
			errc <- hs.ListenAndServe()
		}(hs)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var errs []error
	for _, hs := range servers {
		errs = append(errs, hs.Shutdown(sctx))
	}
	if srv.Import != nil {
		srv.Import.Wait() // a half-done import is safe to redo, but let it finish if it can
	}
	return errors.Join(errs...)
}

// newImporter wires the GitHub release import: the mapping config, Sigstore verification against
// the public-good root (TUF-refreshed, cached on the data volume) and the
// pinned Authenticode policy for sources that need it.
func newImporter(cfgPath, dataDir string, store *server.Store, signer *server.Signer, maxAsset int64, log *slog.Logger) (*server.Importer, error) {
	cfg, err := server.LoadImportConfig(cfgPath, os.Getenv)
	if err != nil {
		return nil, err
	}
	codeSign := map[string]*server.CodeSignPolicy{}
	for name, src := range cfg.Sources {
		if src.AuthenticodeRootSHA256 == "" {
			continue
		}
		p, err := server.NewCodeSignPolicy(src.AuthenticodeRootSHA256, src.AuthenticodeRootPEM, src.AuthenticodeLeafCN)
		if err != nil {
			return nil, fmt.Errorf("source %s: %w", name, err)
		}
		p.LeafDN = src.AuthenticodeLeafSubject
		if src.AuthenticodeLeafEKU != "" {
			if p.LeafEKU, err = server.ParseOID(src.AuthenticodeLeafEKU); err != nil {
				return nil, fmt.Errorf("source %s: %w", name, err)
			}
		}
		codeSign[name] = p
	}
	tufDir := filepath.Join(dataDir, "tuf")
	api := &http.Client{Timeout: 60 * time.Second, CheckRedirect: server.GitHubRedirects}
	// Asset downloads are large; the per-import context bounds them overall.
	dl := &http.Client{Timeout: 15 * time.Minute, CheckRedirect: server.GitHubRedirects}
	return &server.Importer{
		Store: store, Signer: signer, Config: cfg, CodeSign: codeSign,
		Attest: &server.SigstoreAttester{HTTP: api, Load: func() (root.TrustedMaterial, error) {
			return root.NewLiveTrustedRoot(tuf.DefaultOptions().WithCachePath(tufDir))
		}},
		HTTP: dl, MaxAsset: maxAsset, Log: log,
	}, nil
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "file to write the base64 seed to (0600; must not exist)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("keygen: -out is required (the seed is never printed)")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Printf("keyId=%s\npublicKey=%s\n", client.KeyID(pub), base64.StdEncoding.EncodeToString(pub))
	return nil
}

func healthcheck() error {
	addr := env("MOLT_PUBLIC_ADDR", ":8080")
	if addr[0] == ':' {
		addr = "127.0.0.1" + addr
	}
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: HTTP %d", resp.StatusCode)
	}
	return nil
}
