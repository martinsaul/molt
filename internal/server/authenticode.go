package server

import (
	"archive/zip"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sassoftware/relic/v8/lib/authenticode"
)

// CodeSignPolicy is what every .exe in an imported Windows zip must satisfy:
// a valid Authenticode signature over the PE digest, an RFC 3161 timestamp
// from a publicly trusted TSA, and a chain from a leaf with CN LeafCN and the
// code-signing EKU to the root whose SHA-256 is RootSHA256, valid at the
// timestamp.
type CodeSignPolicy struct {
	RootSHA256 string            // lowercase hex
	Root       *x509.Certificate // optional; else the root must be embedded in the signature
	LeafCN     string
	LeafDN     string                // optional: exact leaf subject (Go's RFC 2253 form)
	LeafEKU    asn1.ObjectIdentifier // optional: an EKU the leaf must carry
	TSARoots   *x509.CertPool        // nil = system roots
}

// NewCodeSignPolicy loads the optional root PEM and checks it against the pin.
func NewCodeSignPolicy(rootSHA256, rootPEM, leafCN string) (*CodeSignPolicy, error) {
	p := &CodeSignPolicy{RootSHA256: rootSHA256, LeafCN: leafCN}
	if rootPEM == "" {
		return p, nil
	}
	b, err := os.ReadFile(rootPEM)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: no PEM certificate", rootPEM)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rootPEM, err)
	}
	if got := certSHA256(c); got != rootSHA256 {
		return nil, fmt.Errorf("%s: sha256 %s does not match the pin %s", rootPEM, got, rootSHA256)
	}
	p.Root = c
	// Azure Trusted Signing's TSA chains to the same Microsoft root, which
	// is not in the usual TLS bundles: trust it for timestamps too.
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pool.AddCert(c)
	p.TSARoots = pool
	return p, nil
}

func hasEKU(c *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, u := range c.UnknownExtKeyUsage {
		if u.Equal(oid) {
			return true
		}
	}
	return false
}

// ParseOID parses a dotted OID ("1.3.6.1...").
func ParseOID(s string) (asn1.ObjectIdentifier, error) {
	var oid asn1.ObjectIdentifier
	for _, part := range strings.Split(s, ".") {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("bad OID %q", s)
		}
		oid = append(oid, n)
	}
	if len(oid) < 2 {
		return nil, fmt.Errorf("bad OID %q", s)
	}
	return oid, nil
}

func certSHA256(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return hex.EncodeToString(h[:])
}

const maxExe = 512 << 20

// VerifyZip checks every .exe in the zip at path. DLLs are not checked: an
// app zip may ship many unsigned third-party DLLs, and the zip as a whole is
// covered by its Sigstore attestation. tmpDir receives each exe
// in turn (PE verification needs a seekable file; memory is tight).
func (p *CodeSignPolicy) VerifyZip(path, tmpDir string) (checked []string, err error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if !strings.EqualFold(filepath.Ext(f.Name), ".exe") {
			continue
		}
		if err := p.verifyEntry(f, tmpDir); err != nil {
			return checked, fmt.Errorf("%s: %w", f.Name, err)
		}
		checked = append(checked, f.Name)
	}
	if len(checked) == 0 {
		return nil, errors.New("zip contains no .exe")
	}
	return checked, nil
}

func (p *CodeSignPolicy) verifyEntry(f *zip.File, tmpDir string) error {
	if f.UncompressedSize64 > maxExe {
		return fmt.Errorf("too large (%d bytes)", f.UncompressedSize64)
	}
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	tmp, err := os.CreateTemp(tmpDir, "exe-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := io.Copy(tmp, io.LimitReader(rc, maxExe)); err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return p.VerifyPE(tmp)
}

// VerifyPE checks one PE image.
func (p *CodeSignPolicy) VerifyPE(r io.ReadSeeker) error {
	sigs, err := authenticode.VerifyPE(r, false) // false: recompute and compare the PE digest
	if err != nil {
		return fmt.Errorf("authenticode: %w", err)
	}
	if len(sigs) == 0 {
		return errors.New("not signed")
	}
	for i, sig := range sigs {
		if err := p.checkSig(sig); err != nil {
			return fmt.Errorf("signature %d: %w", i, err)
		}
	}
	return nil
}

func (p *CodeSignPolicy) checkSig(sig authenticode.PESignature) error {
	if sig.ImageHashFunc != crypto.SHA256 && sig.ImageHashFunc != crypto.SHA384 && sig.ImageHashFunc != crypto.SHA512 {
		return fmt.Errorf("weak image digest %v", sig.ImageHashFunc)
	}
	cs := sig.CounterSignature
	if cs == nil {
		return errors.New("no RFC 3161 timestamp")
	}
	if err := cs.VerifyChain(p.TSARoots, nil); err != nil {
		return fmt.Errorf("timestamp chain: %w", err)
	}
	leaf := sig.Certificate
	if leaf == nil {
		return errors.New("no signer certificate")
	}
	if leaf.Subject.CommonName != p.LeafCN {
		return fmt.Errorf("signer CN %q, want %q", leaf.Subject.CommonName, p.LeafCN)
	}
	if p.LeafDN != "" && leaf.Subject.String() != p.LeafDN {
		return fmt.Errorf("signer subject %q, want %q", leaf.Subject.String(), p.LeafDN)
	}
	if len(p.LeafEKU) > 0 && !hasEKU(leaf, p.LeafEKU) {
		return fmt.Errorf("signer lacks EKU %s", p.LeafEKU)
	}
	roots := x509.NewCertPool()
	n := 0
	if p.Root != nil {
		roots.AddCert(p.Root)
		n++
	}
	for _, c := range sig.Intermediates {
		if certSHA256(c) == p.RootSHA256 {
			roots.AddCert(c)
			n++
		}
	}
	if n == 0 {
		return fmt.Errorf("pinned root %s neither configured nor embedded", p.RootSHA256)
	}
	// Only the pinned root is a trust anchor; the chain is checked at the
	// timestamp, so signatures outlive the leaf's validity period.
	if err := sig.Signature.VerifyChain(roots, nil, x509.ExtKeyUsageCodeSigning, cs.SigningTime); err != nil {
		return fmt.Errorf("signer chain: %w", err)
	}
	return nil
}
