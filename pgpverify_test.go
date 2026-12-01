package main

import (
	"errors"
	"os"
	"testing"
)

func readT(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The embedded key is the Tor Browser Developers key, with its signing subkeys.
func TestEmbeddedTorBrowserKey(t *testing.T) {
	keys, err := parseKeys(torBrowserKey)
	if err != nil {
		t.Fatal(err)
	}
	if keys[0].fpr != TorBrowserPrimary {
		t.Fatalf("clé primaire %s, attendu %s", keys[0].fpr, TorBrowserPrimary)
	}
	want := map[string]bool{"022DA248432D2A0E0F54E65E316C1FACD62D07D9": false, "CAAE408AEBE2288E96FC5D5E157432CF78A65729": false}
	for _, k := range keys {
		if _, ok := want[k.fpr]; ok {
			want[k.fpr] = true
		}
	}
	for f, ok := range want {
		if !ok {
			t.Errorf("sous-clé %s absente", f)
		}
	}
}

// Vectors made with GnuPG (testdata/pgp): binary SHA-512, text SHA-256, other key, altered data.
func TestVerifyDetached(t *testing.T) {
	key := readT(t, "testdata/pgp/key.asc")
	data := []byte(readT(t, "testdata/pgp/sums.txt"))
	if _, err := verifyDetached(key, data, readT(t, "testdata/pgp/sums.txt.asc")); err != nil {
		t.Fatalf("binaire SHA-512 : %v", err)
	}
	if _, err := verifyDetached(key, data, readT(t, "testdata/pgp/sums.txt.text.asc")); err != nil {
		t.Fatalf("texte SHA-256 : %v", err)
	}
	if _, err := verifyDetached(key, data, readT(t, "testdata/pgp/sums.txt.autre.asc")); !errors.Is(err, errUnknownKey) {
		t.Fatalf("autre clé : %v, attendu errUnknownKey", err)
	}
	bad := append([]byte{}, data...)
	bad[0] ^= 1
	if _, err := verifyDetached(key, bad, readT(t, "testdata/pgp/sums.txt.asc")); err == nil {
		t.Fatal("données altérées acceptées")
	}
	if _, err := verifyDetached(torBrowserKey, data, readT(t, "testdata/pgp/sums.txt.asc")); !errors.Is(err, errUnknownKey) {
		t.Fatalf("clé Tor Browser : %v, attendu errUnknownKey", err)
	}
}

// checkSums: verified, refused, pending (unreachable, unknown key), fallback to the second place.
func TestCheckSums(t *testing.T) {
	sums := readT(t, "testdata/pgp/sums.txt")
	good := readT(t, "testdata/pgp/sums.txt.asc")
	saved := torBrowserKey
	torBrowserKey = readT(t, "testdata/pgp/key.asc")
	defer func() { torBrowserKey = saved }()
	files := map[string]string{"https://a/" + sumsFile: sums, "https://a/" + sumsFile + ".asc": good}
	get := func(u string) (string, error) {
		if s, ok := files[u]; ok {
			return s, nil
		}
		return "", errors.New("injoignable")
	}
	asset := "tor-expert-bundle-windows-x86_64-15.0.24.tar.gz"
	if v, why := checkSums(get, []string{"https://a/"}, asset, "abc123"); v != sumsVerified {
		t.Fatalf("attendu vérifié : %s", why)
	}
	if v, _ := checkSums(get, []string{"https://a/"}, asset, "ffff"); v != sumsRefused {
		t.Fatal("attendu refusé")
	}
	if v, _ := checkSums(get, []string{"https://x/"}, asset, "abc123"); v != sumsPending {
		t.Fatal("attendu à vérifier (injoignable)")
	}
	if v, _ := checkSums(get, []string{"https://x/", "https://a/"}, asset, "abc123"); v != sumsVerified {
		t.Fatal("attendu vérifié par la seconde source")
	}
	files["https://b/"+sumsFile] = sums
	files["https://b/"+sumsFile+".asc"] = readT(t, "testdata/pgp/sums.txt.autre.asc")
	if v, _ := checkSums(get, []string{"https://b/"}, asset, "abc123"); v != sumsPending {
		t.Fatal("attendu à vérifier (sous-clé inconnue)")
	}
}
