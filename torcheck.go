// torcheck.go: the check of the Tor Expert Bundle against the signed sums of the
// Tor Browser release, at install (--fetch-tor, outside Tor) and, when that check
// stayed out of reach, at the next launch (through Tor, exit confirmed).
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type sumsVerdict int

const (
	sumsVerified sumsVerdict = iota // signature good, digest listed
	sumsPending                     // signed sums out of reach: to be checked
	sumsRefused                     // signature good, digest absent: the archive differs
)

// pendingTor is bin/tor.verify: what the next launch checks.
type pendingTor struct {
	Version string   `json:"version"`
	Asset   string   `json:"asset"`
	Digest  string   `json:"sha256"`
	Dirs    []string `json:"dirs"`
}

func pendingPath(base string) string { return filepath.Join(base, "bin", "tor.verify") }

func (p pendingTor) save(base string) error {
	b, _ := json.MarshalIndent(p, "", " ")
	return os.WriteFile(pendingPath(base), append(b, '\n'), 0o644)
}

// sumsDirs: the official places of one release, in order.
func sumsDirs(dirURL, version string) []string {
	return []string{dirURL, "https://archive.torproject.org/tor-package-archive/torbrowser/" + version + "/"}
}

// checkSums reads sha256sums-signed-build.txt and its .asc in each place until one signature checks out.
func checkSums(get func(string) (string, error), dirs []string, asset, digest string) (sumsVerdict, string) {
	var notes []string
	for _, d := range dirs {
		sums, err := get(d + sumsFile)
		if err != nil {
			notes = append(notes, d+" : "+err.Error())
			continue
		}
		sig, err := get(d + sumsFile + ".asc")
		if err != nil {
			notes = append(notes, d+sumsFile+".asc : "+err.Error())
			continue
		}
		fpr, err := verifyDetached(torBrowserKey, []byte(sums), sig)
		if err != nil {
			if errors.Is(err, errUnknownKey) {
				err = fmt.Errorf("%w (mettez torview à jour pour recevoir la nouvelle sous-clé)", err)
			}
			notes = append(notes, d+" : "+err.Error())
			continue
		}
		for _, line := range strings.Split(sums, "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && strings.EqualFold(f[0], digest) && strings.HasSuffix(f[len(f)-1], asset) {
				return sumsVerified, fmt.Sprintf("somme %s listée dans %s%s, signé par la sous-clé %s de la clé Tor Browser %s", digest, d, sumsFile, fpr, TorBrowserPrimary)
			}
		}
		return sumsRefused, fmt.Sprintf("%s%s, bien signé, liste une autre somme pour %s que %s", d, sumsFile, asset, digest)
	}
	return sumsPending, strings.Join(notes, " ; ")
}

// settlePendingTor runs at launch, after check.torproject.org confirmed the exit: it reads
// bin/tor.verify and checks the signed sums through Tor.
func settlePendingTor(m *torManager) error {
	base, err := os.Getwd()
	if err != nil {
		return nil
	}
	raw, err := os.ReadFile(pendingPath(base))
	if err != nil {
		return nil
	}
	var p pendingTor
	if json.Unmarshal(raw, &p) != nil || p.Digest == "" || len(p.Dirs) == 0 {
		return nil
	}
	c := torHTTPClient(m, 90*time.Second)
	get := func(u string) (string, error) {
		resp, err := c.Get(u)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return string(b), err
	}
	verdict, why := checkSums(get, p.Dirs, p.Asset, p.Digest)
	switch verdict {
	case sumsVerified:
		_ = os.Remove(pendingPath(base))
		logLine("[+] Tor " + p.Version + " vérifié à travers Tor : " + why)
	case sumsRefused:
		m.Close() // Windows refuses to rename the folder of a running tor.exe
		time.Sleep(time.Second)
		q := filepath.Join(base, "bin", "tor.quarantaine-"+time.Now().Format("20060102-150405"))
		if err := os.Rename(filepath.Join(base, "bin", "tor"), q); err != nil {
			return fmt.Errorf("Tor %s : %s. Quarantaine impossible (%v) : supprimez bin/tor et relancez torview --fetch-tor", p.Version, why, err)
		}
		_ = os.Rename(pendingPath(base), filepath.Join(q, "tor.verify"))
		return fmt.Errorf("Tor %s mis en quarantaine dans %s : %s. Relancez torview --fetch-tor", p.Version, q, why)
	default:
		logLine("[!] Tor " + p.Version + " toujours « à vérifier » : " + why)
	}
	return nil
}
