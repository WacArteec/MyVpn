// Package web carries the templates and the static assets inside the binary.
package web

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"sync"
)

//go:embed templates public
var assets embed.FS

// FS returns the embedded tree.
func FS() fs.FS { return assets }

// Templates returns the template subtree.
func Templates() fs.FS {
	sub, err := fs.Sub(assets, "templates")
	if err != nil {
		panic(err)
	}
	return sub
}

// Public returns the static subtree.
func Public() fs.FS {
	sub, err := fs.Sub(assets, "public")
	if err != nil {
		panic(err)
	}
	return sub
}

// assetVersions memoises the content hash of every static file: the hash is
// computed once, on first use, and never changes for a given binary.
var assetVersions sync.Map

// Asset returns the URL of a static file with its content hash as a version.
// The file can then be cached forever: a new build changes the hash, so the
// browser fetches it again without anyone bumping a version by hand.
func Asset(name string) string {
	if cached, ok := assetVersions.Load(name); ok {
		return "/static/" + name + "?v=" + cached.(string)
	}
	sum := sha256.Sum256(mustRead(name))
	version := hex.EncodeToString(sum[:])[:10]
	assetVersions.Store(name, version)
	return "/static/" + name + "?v=" + version
}

func mustRead(name string) []byte {
	data, err := fs.ReadFile(assets, "public/"+name)
	if err != nil {
		panic(fmt.Sprintf("static asset %q is missing from the binary: %v", name, err))
	}
	return data
}
