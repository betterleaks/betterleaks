//go:build cgo && betterleaks_ffi

package main

import (
	"testing"

	"github.com/betterleaks/betterleaks/v2/sources/container"
)

func TestContainerSelection(t *testing.T) {
	s := scannerForTest(t, testConfig, nil)
	const ref = "example.invalid/team/image:v1"
	for _, target := range []string{"archive", "oci_layout", "registry", "docker", "podman"} {
		opts := &containerOptions{Target: target}
		source, err := s.containerSource(ref, opts, nil)
		if err != nil {
			t.Fatal(err)
		}
		src := source.(*container.Source)
		if !src.Anonymous || src.CredentialHelpers || src.PlainHTTP || src.MaxFileSize != int64(s.maxInputBytes) {
			t.Fatalf("unexpected container defaults for %s", target)
		}
		switch target {
		case "archive", "oci_layout":
			if len(src.Images) != 0 || len(src.Archives)+len(src.Layouts) != 1 {
				t.Fatal("local path misclassified")
			}
		case "docker", "podman":
			if src.Daemon != target || len(src.Images) != 1 || src.Images[0] != ref {
				t.Fatal("wrong daemon target")
			}
		case "registry":
			if src.Daemon != "" || len(src.Images) != 1 || src.Images[0] != ref {
				t.Fatal("wrong registry target")
			}
		}
	}
	source, err := s.containerSource(ref, &containerOptions{Target: "registry", UseLocalCredentials: true}, nil)
	if err != nil || source.(*container.Source).Anonymous || source.(*container.Source).CredentialHelpers {
		t.Fatalf("unexpected registry credentials mode: %v", err)
	}
	for _, options := range []containerOptions{
		{}, {Target: "local"}, {Target: "oci_layout", DaemonHost: "unix:///tmp/disabled"},
		{Target: "archive", UseLocalCredentials: true}, {Target: "registry", Platforms: []string{"linux"}},
		{Target: "docker", MaxArchiveBytes: -1}, {Target: "podman", DaemonHost: "unknown://invalid"},
	} {
		if _, err := s.containerSource(ref, &options, nil); err == nil {
			t.Errorf("accepted %+v", options)
		}
	}
}
