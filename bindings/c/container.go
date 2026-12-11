//go:build cgo && betterleaks_ffi

package main

import (
	"log/slog"
	"strings"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/container"
	"github.com/google/go-containerregistry/pkg/name"
)

type containerOptions struct {
	Target              string   `json:"target"`
	Platforms           []string `json:"platforms"`
	MaxFileBytes        *int64   `json:"max_file_bytes"`
	MaxArchiveBytes     int64    `json:"max_archive_bytes"`
	MaxArchiveDepth     *int     `json:"max_archive_depth"`
	UseLocalCredentials bool     `json:"use_local_credentials"`
	DaemonHost          string   `json:"daemon_host"`
}

// The target is always explicit. A missing archive must never initiate a pull.
func (s *nativeScanner) containerSource(input string, o *containerOptions, logger *slog.Logger) (sources.Source, error) {
	src := &container.Source{
		Platforms: o.Platforms, MaxFileSize: int64(s.maxInputBytes), MaxArchiveSize: o.MaxArchiveBytes,
		MaxArchiveDepth: 8, Prefilter: s.prefilter, Logger: logger,
		Anonymous: true, DaemonHost: o.DaemonHost,
	}
	if o.MaxFileBytes != nil {
		if *o.MaxFileBytes <= 0 {
			return nil, failure(statusInvalid, "max_file_bytes must be positive")
		}
		src.MaxFileSize = *o.MaxFileBytes
	}
	if o.MaxArchiveDepth != nil {
		if *o.MaxArchiveDepth < 0 || *o.MaxArchiveDepth > 8 {
			return nil, failure(statusInvalid, "max_archive_depth must be between 0 and 8")
		}
		src.MaxArchiveDepth = *o.MaxArchiveDepth
	}
	if o.UseLocalCredentials && o.Target != "registry" {
		return nil, failure(statusInvalid, "use_local_credentials requires a registry target")
	}
	switch o.Target {
	case "archive":
		src.Archives = []string{input}
	case "oci_layout":
		src.Layouts = []string{input}
	case "registry":
		if _, err := name.ParseReference(input); err != nil || !utf8.ValidString(input) {
			return nil, failure(statusInvalid, "invalid registry image reference")
		}
		src.Images = []string{input}
		src.Anonymous = !o.UseLocalCredentials
	case "docker", "podman":
		if strings.TrimSpace(input) == "" || !utf8.ValidString(input) {
			return nil, failure(statusInvalid, "invalid daemon image reference")
		}
		src.Images = []string{input}
		src.Daemon = o.Target
	default:
		return nil, failure(statusInvalid, "expected archive, oci_layout, registry, docker or podman")
	}
	if err := src.Validate(); err != nil {
		return nil, &apiError{statusInvalid, err}
	}
	return src, nil
}
