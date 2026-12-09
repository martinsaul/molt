package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/pe"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sassoftware/relic/v8/lib/authenticode"
	"github.com/sassoftware/relic/v8/lib/certloader"
	"github.com/sassoftware/relic/v8/lib/pkcs7"
	"github.com/sassoftware/relic/v8/lib/pkcs9"
)

// testCA is a throwaway CA. Fixtures are generated per test run; nothing
// here is a real key.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serial int64

func mkCert(t *testing.T, tmpl *x509.Certificate, parent *testCA) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial++
	tmpl.SerialNumber = big.NewInt(serial)
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-time.Hour)
		tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	}
	pcert, pkey := tmpl, key
	if parent != nil {
		pcert, pkey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, pcert, &key.PublicKey, pkey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{c, key}
}

func mkRoot(t *testing.T, cn string) *testCA {
	return mkCert(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: cn}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage:  x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-365 * 24 * time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
	}, nil)
}

func mkLeaf(t *testing.T, root *testCA, cn string, eku []x509.ExtKeyUsage, from, to time.Time) *testCA {
	return mkCert(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: cn}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: eku, NotBefore: from, NotAfter: to,
	}, root)
}

// fakeTSA issues RFC 3161 tokens at a fixed time.
type fakeTSA struct {
	ca *testCA
	at time.Time
}

func (f fakeTSA) Timestamp(ctx context.Context, req *pkcs9.Request) (*pkcs7.ContentInfoSignedData, error) {
	d := sha256.Sum256(req.EncryptedDigest)
	gt, err := asn1.MarshalWithParams(f.at.UTC(), "generalized")
	if err != nil {
		return nil, err
	}
	var genTime asn1.RawValue
	if _, err := asn1.Unmarshal(gt, &genTime); err != nil {
		return nil, err
	}
	info := pkcs9.TSTInfo{
		Version: 1, Policy: asn1.ObjectIdentifier{1, 2, 3, 4},
		MessageImprint: pkcs9.MessageImprint{
			HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, Parameters: asn1.NullRawValue},
			HashedMessage: d[:],
		},
		SerialNumber: big.NewInt(42), GenTime: genTime,
	}
	der, err := asn1.Marshal(info)
	if err != nil {
		return nil, err
	}
	b := pkcs7.NewBuilder(f.ca.key, []*x509.Certificate{f.ca.cert}, crypto.SHA256)
	// RFC 3161: eContent is an OCTET STRING holding the DER TSTInfo.
	if err := b.SetContent(pkcs9.OidTSTInfo, der); err != nil {
		return nil, err
	}
	return b.Sign()
}

// codeSignPKI is a publisher's code-signing root + leaf, and a public TSA.
type codeSignPKI struct {
	root, leaf *testCA
	tsaRoot    *testCA
	tsa        fakeTSA
}

func newCodeSignPKI(t *testing.T) *codeSignPKI {
	p := &codeSignPKI{root: mkRoot(t, "Test Code Signing Root"), tsaRoot: mkRoot(t, "Test TSA Root")}
	// The leaf has expired; the signature is still good because it was
	// timestamped while the leaf was valid.
	p.leaf = mkLeaf(t, p.root, "Example Publisher", []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	tsaLeaf := mkLeaf(t, p.tsaRoot, "Test TSA", []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		time.Now().Add(-72*time.Hour), time.Now().Add(72*time.Hour))
	p.tsa = fakeTSA{ca: tsaLeaf, at: time.Now().Add(-24 * time.Hour)}
	return p
}

func (p *codeSignPKI) policy() *CodeSignPolicy {
	pool := x509.NewCertPool()
	pool.AddCert(p.tsaRoot.cert)
	return &CodeSignPolicy{RootSHA256: certSHA256(p.root.cert), Root: p.root.cert, LeafCN: "Example Publisher", TSARoots: pool}
}

// signPE signs exe with leaf (chain up to root), timestamped by tsa (nil: none).
func signPE(t *testing.T, exe []byte, leaf, root *testCA, tsa pkcs9.Timestamper) []byte {
	t.Helper()
	dir := t.TempDir()
	in := filepath.Join(dir, "in.exe")
	if err := os.WriteFile(in, exe, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	pd, err := authenticode.DigestPE(f, crypto.SHA256, false)
	if err != nil {
		t.Fatal(err)
	}
	cert := &certloader.Certificate{Leaf: leaf.cert, Certificates: []*x509.Certificate{leaf.cert, root.cert},
		PrivateKey: leaf.key, Timestamper: tsa}
	patch, _, err := pd.Sign(context.Background(), cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.exe")
	if err := patch.Apply(f, out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// unsignedExe builds a minimal valid PE32+ console executable (headers plus
// one .text section holding "xor eax,eax; ret"), so the tests need no
// binary fixture.
func unsignedExe(t *testing.T) []byte {
	t.Helper()
	const (
		peOff      = 0x40
		optSize    = 240
		fileAlign  = 0x200
		sectAlign  = 0x1000
		textRVA    = 0x1000
		headerSize = 0x200
	)
	b := make([]byte, headerSize+fileAlign)
	le := binary.LittleEndian
	copy(b, "MZ")
	le.PutUint32(b[0x3c:], peOff)
	copy(b[peOff:], "PE\x00\x00")
	coff := peOff + 4
	le.PutUint16(b[coff:], 0x8664)     // AMD64
	le.PutUint16(b[coff+2:], 1)        // sections
	le.PutUint16(b[coff+16:], optSize) // SizeOfOptionalHeader
	le.PutUint16(b[coff+18:], 0x0022)  // executable, large address aware
	o := coff + 20
	le.PutUint16(b[o:], 0x20b) // PE32+
	b[o+2] = 14
	le.PutUint32(b[o+4:], fileAlign)          // SizeOfCode
	le.PutUint32(b[o+16:], textRVA)           // AddressOfEntryPoint
	le.PutUint32(b[o+20:], textRVA)           // BaseOfCode
	le.PutUint64(b[o+24:], 0x140000000)       // ImageBase
	le.PutUint32(b[o+32:], sectAlign)         // SectionAlignment
	le.PutUint32(b[o+36:], fileAlign)         // FileAlignment
	le.PutUint16(b[o+40:], 6)                 // MajorOperatingSystemVersion
	le.PutUint16(b[o+48:], 6)                 // MajorSubsystemVersion
	le.PutUint32(b[o+56:], textRVA+sectAlign) // SizeOfImage
	le.PutUint32(b[o+60:], headerSize)        // SizeOfHeaders
	le.PutUint16(b[o+68:], 3)                 // console subsystem
	le.PutUint16(b[o+70:], 0x8160)            // DllCharacteristics
	le.PutUint64(b[o+72:], 0x100000)          // stack reserve
	le.PutUint64(b[o+80:], 0x1000)            // stack commit
	le.PutUint64(b[o+88:], 0x100000)          // heap reserve
	le.PutUint64(b[o+96:], 0x1000)            // heap commit
	le.PutUint32(b[o+108:], 16)               // NumberOfRvaAndSizes
	sec := o + optSize
	copy(b[sec:], ".text")
	le.PutUint32(b[sec+8:], 3)           // VirtualSize
	le.PutUint32(b[sec+12:], textRVA)    // VirtualAddress
	le.PutUint32(b[sec+16:], fileAlign)  // SizeOfRawData
	le.PutUint32(b[sec+20:], headerSize) // PointerToRawData
	le.PutUint32(b[sec+36:], 0x60000020) // code, execute, read
	copy(b[headerSize:], []byte{0x31, 0xc0, 0xc3})
	if _, err := pe.NewFile(bytes.NewReader(b)); err != nil {
		t.Fatalf("generated PE does not parse: %v", err)
	}
	return b
}

func mkZip(t *testing.T, files map[string][]byte) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, b := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(b)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestAuthenticode(t *testing.T) {
	p := newCodeSignPKI(t)
	raw := unsignedExe(t)
	good := signPE(t, raw, p.leaf, p.root, p.tsa)

	other := mkRoot(t, "Impostor Root")
	impostor := mkLeaf(t, other, "Example Publisher", []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	wrongCN := mkLeaf(t, p.root, "Someone Else", []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	noEKU := mkLeaf(t, p.root, "Example Publisher", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	// Signed after the leaf expired: the timestamp is outside its validity.
	late := fakeTSA{ca: p.tsa.ca, at: time.Now().Add(-30 * time.Minute)}
	untrustedTSA := fakeTSA{ca: mkLeaf(t, mkRoot(t, "Rogue TSA Root"), "Rogue TSA",
		[]x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}, time.Now().Add(-72*time.Hour), time.Now().Add(72*time.Hour)),
		at: p.tsa.at}

	tampered := bytes.Clone(good)
	tampered[0x200] ^= 0xff // first byte of .text, covered by the PE digest

	cases := []struct {
		name string
		exe  []byte
		want string // "" = ok
	}{
		{"good", good, ""},
		{"unsigned", raw, "no signatures"},
		{"tampered", tampered, "digest"},
		{"impostor root", signPE(t, raw, impostor, other, p.tsa), "signer chain"},
		{"wrong CN", signPE(t, raw, wrongCN, p.root, p.tsa), "signer CN"},
		{"no code-signing EKU", signPE(t, raw, noEKU, p.root, p.tsa), "signer chain"},
		{"no timestamp", signPE(t, raw, p.leaf, p.root, nil), "no RFC 3161 timestamp"},
		{"timestamp after expiry", signPE(t, raw, p.leaf, p.root, late), "signer chain"},
		{"untrusted TSA", signPE(t, raw, p.leaf, p.root, untrustedTSA), "timestamp chain"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := p.policy().VerifyPE(bytes.NewReader(c.exe))
			if c.want == "" {
				if err != nil {
					t.Fatalf("want ok, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}

	t.Run("subject DN and EKU pins", func(t *testing.T) {
		eku := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 97, 4242}
		tagged := mkCert(t, &x509.Certificate{
			Subject:     pkix.Name{CommonName: "Example Publisher", Organization: []string{"Example Publisher"}, Country: []string{"US"}},
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, UnknownExtKeyUsage: []asn1.ObjectIdentifier{eku},
			NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour),
		}, p.root)
		exe := signPE(t, raw, tagged, p.root, p.tsa)
		pol := p.policy()
		pol.LeafDN, pol.LeafEKU = "CN=Example Publisher,O=Example Publisher,C=US", eku
		if err := pol.VerifyPE(bytes.NewReader(exe)); err != nil {
			t.Fatalf("matching pins: %v", err)
		}
		// Same CN, different identity (the original leaf): both pins catch it.
		if err := pol.VerifyPE(bytes.NewReader(good)); err == nil || !strings.Contains(err.Error(), "signer subject") {
			t.Fatalf("DN pin: %v", err)
		}
		pol.LeafDN = ""
		if err := pol.VerifyPE(bytes.NewReader(good)); err == nil || !strings.Contains(err.Error(), "lacks EKU") {
			t.Fatalf("EKU pin: %v", err)
		}
		if _, err := ParseOID("1.3.x"); err == nil {
			t.Fatal("bad OID parsed")
		}
	})

	t.Run("pin without configured root", func(t *testing.T) {
		pol := p.policy()
		pol.Root = nil // the root is not embedded (Chain() stops below it), so nothing anchors
		if err := pol.VerifyPE(bytes.NewReader(good)); err == nil || !strings.Contains(err.Error(), "neither configured nor embedded") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("zip", func(t *testing.T) {
		dir := t.TempDir()
		write := func(name string, b []byte) string {
			path := filepath.Join(dir, name)
			os.WriteFile(path, b, 0o600)
			return path
		}
		ok := write("ok.zip", mkZip(t, map[string][]byte{"myapp/myapp.exe": good, "myapp/Updater.EXE": good, "myapp/readme.txt": []byte("hi")}))
		if got, err := p.policy().VerifyZip(ok, dir); err != nil || len(got) != 2 {
			t.Fatalf("ok zip: %v %v", got, err)
		}
		bad := write("bad.zip", mkZip(t, map[string][]byte{"myapp/myapp.exe": good, "myapp/helper.exe": raw}))
		if _, err := p.policy().VerifyZip(bad, dir); err == nil || !strings.Contains(err.Error(), "helper.exe") {
			t.Fatalf("one unsigned exe: %v", err)
		}
		none := write("none.zip", mkZip(t, map[string][]byte{"readme.txt": []byte("hi")}))
		if _, err := p.policy().VerifyZip(none, dir); err == nil {
			t.Fatal("zip without exe passed")
		}
	})

	t.Run("root PEM must match pin", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "root.pem")
		os.WriteFile(path, pemCert(p.root.cert), 0o600)
		if _, err := NewCodeSignPolicy(certSHA256(p.root.cert), path, "Example Publisher"); err != nil {
			t.Fatal(err)
		}
		if _, err := NewCodeSignPolicy(strings.Repeat("0", 64), path, "Example Publisher"); err == nil {
			t.Fatal("pin mismatch accepted")
		}
	})
}

func pemCert(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}
