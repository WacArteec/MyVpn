// Package web carries the templates and the static assets inside the binary.
package web

import (
	"embed"
	"io/fs"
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
