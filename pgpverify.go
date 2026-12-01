// pgpverify.go: checks the OpenPGP signature of the Tor Browser sums file
// (sha256sums-signed-build.txt.asc) with the Go standard library alone.
//
// Scope, on purpose narrow: OpenPGP v4 keys and signatures, RSA, SHA-256/384/512,
// detached binary (0x00) or text (0x01) signatures, ASCII armor. The trusted key
// is tor-browser-developers.asc, embedded at build time: primary key
// EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290 (Tor Browser Developers),
// checked by torview against https://support.torproject.org/tbb/how-to-verify-signature/.
// Each signing subkey of that key counts, except the revoked ones listed below.
// A signature by a subkey absent from the embedded key reads as « unknown key »:
// torview then installs Tor « to be checked » and checks again through Tor.
package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

//go:embed tor-browser-developers.asc
var torBrowserKey string

// TorBrowserPrimary is the fingerprint of the embedded primary key.
const TorBrowserPrimary = "EF6E286DDA85EA2A4BA7DE684E2C6E8793298290"

// revokedSubkeys: key ids revoked by the Tor Browser developers (2015-08-26).
var revokedSubkeys = map[string]bool{"2D000988589839A3": true}

var errUnknownKey = errors.New("signature par une sous-clé absente de la clé embarquée")

type pgpKey struct {
	id  string // 16 hex signs, upper case
	fpr string // 40 hex signs, upper case
	pub *rsa.PublicKey
}

func dearmor(s string) ([]byte, error) {
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	in, body := false, false
	var b strings.Builder
	for sc.Scan() {
		ln := strings.TrimRight(sc.Text(), "\r ")
		switch {
		case strings.HasPrefix(ln, "-----BEGIN PGP"):
			in, body = true, false
		case strings.HasPrefix(ln, "-----END PGP"):
			if !in {
				return nil, errors.New("armure PGP mal formée")
			}
			return base64.StdEncoding.DecodeString(b.String())
		case !in:
		case !body:
			if ln == "" {
				body = true
			}
		case strings.HasPrefix(ln, "="):
		default:
			b.WriteString(ln)
		}
	}
	return nil, errors.New("armure PGP absente")
}

type packet struct {
	tag  int
	body []byte
}

func readPackets(b []byte) ([]packet, error) {
	var out []packet
	for len(b) > 0 {
		h := b[0]
		if h&0x80 == 0 {
			return nil, errors.New("en-tête de paquet invalide")
		}
		var tag, n, hl int
		if h&0x40 != 0 { // new format
			tag = int(h & 0x3f)
			if len(b) < 2 {
				return nil, errors.New("paquet tronqué")
			}
			switch l := int(b[1]); {
			case l < 192:
				n, hl = l, 2
			case l < 224:
				if len(b) < 3 {
					return nil, errors.New("paquet tronqué")
				}
				n, hl = (l-192)<<8+int(b[2])+192, 3
			case l == 255:
				if len(b) < 6 {
					return nil, errors.New("paquet tronqué")
				}
				n, hl = int(binary.BigEndian.Uint32(b[2:6])), 6
			default:
				return nil, errors.New("longueur partielle non prise en charge")
			}
		} else { // old format
			tag = int(h>>2) & 0x0f
			switch h & 3 {
			case 0:
				n, hl = int(b[1]), 2
			case 1:
				n, hl = int(binary.BigEndian.Uint16(b[1:3])), 3
			case 2:
				n, hl = int(binary.BigEndian.Uint32(b[1:5])), 5
			default:
				n, hl = len(b)-1, 1
			}
		}
		if hl+n > len(b) || n < 0 {
			return nil, errors.New("paquet tronqué")
		}
		out = append(out, packet{tag, b[hl : hl+n]})
		b = b[hl+n:]
	}
	return out, nil
}

func readMPI(b []byte) (*big.Int, []byte, error) {
	if len(b) < 2 {
		return nil, nil, errors.New("MPI tronqué")
	}
	bits := int(binary.BigEndian.Uint16(b))
	n := (bits + 7) / 8
	if len(b) < 2+n {
		return nil, nil, errors.New("MPI tronqué")
	}
	return new(big.Int).SetBytes(b[2 : 2+n]), b[2+n:], nil
}

// parseKeys returns the RSA keys (primary and subkeys) of an armored key block.
func parseKeys(armored string) ([]pgpKey, error) {
	raw, err := dearmor(armored)
	if err != nil {
		return nil, err
	}
	ps, err := readPackets(raw)
	if err != nil {
		return nil, err
	}
	var keys []pgpKey
	for _, p := range ps {
		if p.tag != 6 && p.tag != 14 {
			continue
		}
		b := p.body
		if len(b) < 6 || b[0] != 4 || (b[5] != 1 && b[5] != 3) {
			continue // v4 RSA only
		}
		nn, rest, err := readMPI(b[6:])
		if err != nil {
			return nil, err
		}
		e, _, err := readMPI(rest)
		if err != nil {
			return nil, err
		}
		h := sha1.New()
		h.Write([]byte{0x99, byte(len(b) >> 8), byte(len(b))})
		h.Write(b)
		fpr := strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
		keys = append(keys, pgpKey{id: fpr[24:], fpr: fpr, pub: &rsa.PublicKey{N: nn, E: int(e.Int64())}})
	}
	if len(keys) == 0 {
		return nil, errors.New("aucune clé RSA v4 dans le bloc")
	}
	return keys, nil
}

// issuer reads the issuer key id (subpacket 16) or fingerprint (subpacket 33).
func issuer(sub []byte) string {
	for len(sub) > 0 {
		var n, hl int
		switch l := int(sub[0]); {
		case l < 192:
			n, hl = l, 1
		case l < 255:
			if len(sub) < 2 {
				return ""
			}
			n, hl = (l-192)<<8+int(sub[1])+192, 2
		default:
			if len(sub) < 5 {
				return ""
			}
			n, hl = int(binary.BigEndian.Uint32(sub[1:5])), 5
		}
		if n < 1 || hl+n > len(sub) {
			return ""
		}
		typ, d := sub[hl]&0x7f, sub[hl+1:hl+n]
		if typ == 16 && len(d) == 8 {
			return strings.ToUpper(hex.EncodeToString(d))
		}
		if typ == 33 && len(d) == 21 {
			return strings.ToUpper(hex.EncodeToString(d[1:]))
		}
		sub = sub[hl+n:]
	}
	return ""
}

// verifyDetached checks an armored detached signature of data against the armored key block.
// It returns the fingerprint of the subkey that signed.
func verifyDetached(keyArmored string, data []byte, sigArmored string) (string, error) {
	keys, err := parseKeys(keyArmored)
	if err != nil {
		return "", fmt.Errorf("clé : %w", err)
	}
	raw, err := dearmor(sigArmored)
	if err != nil {
		return "", fmt.Errorf("signature : %w", err)
	}
	ps, err := readPackets(raw)
	if err != nil {
		return "", fmt.Errorf("signature : %w", err)
	}
	var last error = errors.New("aucun paquet de signature")
	for _, p := range ps {
		if p.tag != 2 {
			continue
		}
		fpr, err := verifySigPacket(keys, data, p.body)
		if err == nil {
			return fpr, nil
		}
		last = err
	}
	return "", last
}

func verifySigPacket(keys []pgpKey, data, b []byte) (string, error) {
	if len(b) < 6 || b[0] != 4 {
		return "", errors.New("signature v4 attendue")
	}
	sigType, pubAlg, hashAlg := b[1], b[2], b[3]
	if pubAlg != 1 && pubAlg != 3 {
		return "", errors.New("signature RSA attendue")
	}
	hl := int(binary.BigEndian.Uint16(b[4:6]))
	if len(b) < 6+hl+2 {
		return "", errors.New("signature tronquée")
	}
	hashed := b[6 : 6+hl]
	rest := b[6+hl:]
	ul := int(binary.BigEndian.Uint16(rest[:2]))
	if len(rest) < 2+ul+2 {
		return "", errors.New("signature tronquée")
	}
	unhashed := rest[2 : 2+ul]
	left16 := rest[2+ul : 2+ul+2]
	s, _, err := readMPI(rest[2+ul+2:])
	if err != nil {
		return "", err
	}
	var hf crypto.Hash
	switch hashAlg {
	case 8:
		hf = crypto.SHA256
	case 9:
		hf = crypto.SHA384
	case 10:
		hf = crypto.SHA512
	default:
		return "", fmt.Errorf("algorithme de hachage %d non pris en charge", hashAlg)
	}
	switch sigType {
	case 0x00:
	case 0x01: // canonical text: CRLF line ends
		data = bytes.ReplaceAll(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
	default:
		return "", fmt.Errorf("type de signature 0x%02x non pris en charge", sigType)
	}
	h := hf.New()
	h.Write(data)
	h.Write(b[:6+hl])
	trailer := []byte{4, 0xff, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(trailer[2:], uint32(6+hl))
	h.Write(trailer)
	digest := h.Sum(nil)
	if digest[0] != left16[0] || digest[1] != left16[1] {
		return "", errors.New("signature fausse (empreinte de contrôle)")
	}
	who := issuer(hashed)
	if who == "" {
		who = issuer(unhashed)
	}
	for _, k := range keys {
		if who != "" && who != k.id && who != k.fpr {
			continue
		}
		if revokedSubkeys[k.id] {
			continue
		}
		sb := s.Bytes()
		size := k.pub.Size()
		if len(sb) > size {
			continue
		}
		padded := make([]byte, size)
		copy(padded[size-len(sb):], sb)
		if rsa.VerifyPKCS1v15(k.pub, hf, digest, padded) == nil {
			return k.fpr, nil
		}
		if who != "" {
			return "", errors.New("signature fausse")
		}
	}
	if who != "" {
		return "", errUnknownKey
	}
	return "", errors.New("signature fausse")
}
