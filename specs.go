package pqcauditor

import (
	"embed"
	"io/fs"
)

//go:embed specs/*.json specs/mandates/*.yaml
var pinnedSpecs embed.FS

// Specs returns the repository's pinned, offline schema, registry and mandate files.
func Specs() fs.FS {
	specs, err := fs.Sub(pinnedSpecs, "specs")
	if err != nil {
		panic(err)
	}
	return specs
}
