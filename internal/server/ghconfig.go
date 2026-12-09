package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// ImportConfig maps GitHub release assets to Molt releases. It is
// a read-only file (MOLT_IMPORT_CONFIG); webhook secrets come from the env
// variable each source names, never from the file.
//
//	{"sources": {"myapp": {
//	  "repo": "example-org/myapp",
//	  "workflow": ".github/workflows/release.yml",
//	  "secretEnv": "MOLT_GITHUB_WEBHOOK_SECRET_MYAPP",
//	  "authenticodeRootSHA256": "<sha256 of the pinned root cert>",
//	  "authenticodeRootPEM": "/etc/molt/myapp-root.pem",
//	  "authenticodeLeafCN": "Example Publisher",
//	  "assets": [
//	    {"name": "myapp-windows_{ver}-{N}.zip", "package": "myapp",
//	     "platform": "windows-amd64", "kind": "zip", "authenticode": true}
//	  ]}}}
type ImportConfig struct {
	Sources map[string]*ImportSource `json:"sources"`
}

type ImportSource struct {
	Repo                   string `json:"repo"`
	Workflow               string `json:"workflow"`
	SecretEnv              string `json:"secretEnv"`
	AuthenticodeRootSHA256 string `json:"authenticodeRootSHA256"`
	AuthenticodeRootPEM    string `json:"authenticodeRootPEM"`
	AuthenticodeLeafCN     string `json:"authenticodeLeafCN"`
	// Optional tighter pins: the leaf's full subject DN (as Go prints it)
	// and an EKU OID it must carry (Azure Trusted Signing puts a
	// per-identity-validation OID 1.3.6.1.4.1.311.97.<id> on every leaf).
	AuthenticodeLeafSubject string      `json:"authenticodeLeafSubject"`
	AuthenticodeLeafEKU     string      `json:"authenticodeLeafEKU"`
	Assets                  []AssetRule `json:"assets"`
	secret                  []byte
	name                    string
}

// AssetRule matches one asset per release. Name is a template: {ver} is the
// version, {N} the build number, which must equal the tag's N.
type AssetRule struct {
	Name         string `json:"name"`
	Package      string `json:"package"`
	Platform     string `json:"platform"`
	Kind         string `json:"kind"`
	Authenticode bool   `json:"authenticode"`
	re           *regexp.Regexp
}

var (
	reRepo     = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)
	reWorkflow = regexp.MustCompile(`^\.github/workflows/[A-Za-z0-9._-]+\.ya?ml$`)
	// The build's last digit is its channel: bN0 is a beta,
	// bN1-stable the stable promotion of the same commit, so the two never
	// share a build number.
	reTag    = regexp.MustCompile(`^b([1-9][0-9]{0,16}0)$|^b([1-9][0-9]{0,16}1)-stable$`)
	reFP     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reCommit = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
)

func LoadImportConfig(path string, getenv func(string) string) (*ImportConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c ImportConfig
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(c.Sources) == 0 {
		return nil, fmt.Errorf("%s: no sources", path)
	}
	for name, src := range c.Sources {
		if err := src.init(name, getenv); err != nil {
			return nil, fmt.Errorf("%s: source %s: %w", path, name, err)
		}
	}
	return &c, nil
}

func (s *ImportSource) init(name string, getenv func(string) string) error {
	s.name = name
	switch {
	case !reName.MatchString(name):
		return errors.New("bad source name")
	case !reRepo.MatchString(s.Repo):
		return errors.New("repo must be owner/name")
	case !reWorkflow.MatchString(s.Workflow):
		return errors.New("workflow must be .github/workflows/<file>.yml")
	case s.SecretEnv == "":
		return errors.New("secretEnv is required")
	case len(s.Assets) == 0:
		return errors.New("no assets")
	}
	// Unset: the webhook is off for this source (until it is created on
	// GitHub); admin imports still work. Set but weak: refuse to start.
	if v := getenv(s.SecretEnv); v != "" && len(v) < 20 {
		return fmt.Errorf("env %s: webhook secret must be at least 20 chars", s.SecretEnv)
	} else if v != "" {
		s.secret = []byte(v)
	}
	s.AuthenticodeRootSHA256 = strings.ToLower(strings.ReplaceAll(s.AuthenticodeRootSHA256, ":", ""))
	if s.AuthenticodeLeafEKU != "" {
		if _, err := ParseOID(s.AuthenticodeLeafEKU); err != nil {
			return fmt.Errorf("authenticodeLeafEKU: %w", err)
		}
	}
	seen := map[string]bool{}
	for i := range s.Assets {
		a := &s.Assets[i]
		switch {
		case !reName.MatchString(a.Package):
			return fmt.Errorf("asset %q: bad package", a.Name)
		case !rePlatform.MatchString(a.Platform):
			return fmt.Errorf("asset %q: bad platform", a.Name)
		case !kinds[a.Kind]:
			return fmt.Errorf("asset %q: bad kind", a.Name)
		case seen[a.Package+"/"+a.Platform]:
			return fmt.Errorf("asset %q: %s/%s mapped twice", a.Name, a.Package, a.Platform)
		case a.Authenticode && a.Kind != "zip" && a.Kind != "exe":
			return fmt.Errorf("asset %q: authenticode applies to zip (every .exe inside) or exe only", a.Name)
		case a.Authenticode && (!reFP.MatchString(s.AuthenticodeRootSHA256) || s.AuthenticodeLeafCN == ""):
			return fmt.Errorf("asset %q: authenticode needs authenticodeRootSHA256 and authenticodeLeafCN", a.Name)
		}
		seen[a.Package+"/"+a.Platform] = true
		re, err := compileAssetTemplate(a.Name)
		if err != nil {
			return fmt.Errorf("asset %q: %w", a.Name, err)
		}
		a.re = re
	}
	return nil
}

// compileAssetTemplate turns "myapp_{ver}-{N}_amd64.deb" into an anchored
// regexp. {ver} excludes '-' and '_' so "-{N}" parses unambiguously.
func compileAssetTemplate(t string) (*regexp.Regexp, error) {
	if strings.Count(t, "{ver}") != 1 || strings.Count(t, "{N}") != 1 {
		return nil, errors.New("name needs exactly one {ver} and one {N}")
	}
	q := regexp.QuoteMeta(t)
	q = strings.Replace(q, `\{ver\}`, `(?P<ver>[0-9A-Za-z][0-9A-Za-z.+~]{0,63})`, 1)
	q = strings.Replace(q, `\{N\}`, `(?P<n>[1-9][0-9]{0,17})`, 1)
	return regexp.Compile("^" + q + "$")
}

// match returns the version and build number encoded in an asset name.
func (a *AssetRule) match(name string) (ver, n string, ok bool) {
	m := a.re.FindStringSubmatch(name)
	if m == nil {
		return "", "", false
	}
	return m[a.re.SubexpIndex("ver")], m[a.re.SubexpIndex("n")], true
}

func (s *ImportSource) Name() string { return s.name }

// HookEnabled reports whether a webhook secret is configured.
func (s *ImportSource) HookEnabled() bool { return len(s.secret) > 0 }

// SAN is the exact Fulcio certificate identity every attestation of tag must
// carry: the release workflow, run for that tag.
func (s *ImportSource) SAN(tag string) string {
	return "https://github.com/" + s.Repo + "/" + s.Workflow + "@refs/tags/" + tag
}

// Packages lists the distinct target packages, for ACL checks.
func (s *ImportSource) Packages() []string {
	var out []string
	seen := map[string]bool{}
	for _, a := range s.Assets {
		if !seen[a.Package] {
			seen[a.Package] = true
			out = append(out, a.Package)
		}
	}
	return out
}
