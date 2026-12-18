package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCatalog(t *testing.T) {
	root, err := repositoryRoot()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "bindings/rust/sys/targets.json"))
	if err != nil {
		t.Fatal(err)
	}
	var specs []targetSpec
	if err := json.Unmarshal(data, &specs); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"aarch64-apple-darwin": true, "x86_64-apple-darwin": true,
		"aarch64-unknown-linux-gnu": true, "x86_64-unknown-linux-gnu": true,
	}
	for _, spec := range specs {
		if !want[spec.Target] {
			t.Fatalf("unexpected or duplicated target %s", spec.Target)
		}
		delete(want, spec.Target)
		selected, err := selectTarget(specs, spec.Target, "darwin", "arm64")
		if err != nil || selected.Target != spec.Target {
			t.Fatalf("explicit cross target not selected: %s: %v", spec.Target, err)
		}
		if len(spec.Libraries) == 0 || spec.GOOS == "" || spec.GOARCH == "" {
			t.Fatalf("incomplete target %s", spec.Target)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing targets: %v", want)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		selected, err := selectTarget(specs, "", "linux", arch)
		if err != nil || selected.Libc != "gnu" || selected.GOARCH != arch {
			t.Fatalf("wrong Linux default: %+v: %v", selected, err)
		}
	}
	if _, err := selectTarget(specs, "", "windows", "amd64"); err == nil {
		t.Fatal("Windows must remain explicitly unsupported")
	}
	if _, err := selectTarget(specs, "aarch64-unknown-linux-musl", "linux", "arm64"); err == nil || !strings.Contains(err.Error(), "musl") {
		t.Fatalf("musl must be rejected with the runtime limitation: %v", err)
	}
}

func TestTargetEnvironment(t *testing.T) {
	t.Setenv("CC", "target-cc")
	t.Setenv("GOOS", "windows")
	t.Setenv("CGO_ENABLED", "0")
	t.Setenv("CGO_CPPFLAGS", "-DUSER_FLAG")
	spec := targetSpec{GOOS: "linux", GOARCH: "arm64", Libc: "gnu"}
	env := map[string]string{}
	for _, entry := range targetEnvironment(spec) {
		key, value, _ := strings.Cut(entry, "=")
		env[key] = value
	}
	if env["GOOS"] != "linux" || env["GOARCH"] != "arm64" || env["CGO_ENABLED"] != "1" || env["CC"] != "target-cc" {
		t.Fatalf("wrong target environment: GOOS=%q GOARCH=%q CGO_ENABLED=%q CC=%q", env["GOOS"], env["GOARCH"], env["CGO_ENABLED"], env["CC"])
	}
	if !strings.Contains(env["CGO_CPPFLAGS"], "-DUSER_FLAG") || !strings.Contains(env["CGO_CPPFLAGS"], "-DBL_LIBC_GNU") {
		t.Fatal("libc check must preserve caller CPPFLAGS")
	}
}

func TestCopyFileCannotTruncateItsSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "LICENSE")
	if err := os.WriteFile(path, []byte("keep this"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(path, path); err == nil {
		t.Fatal("copying onto the source must fail")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "keep this" {
		t.Fatalf("source was changed: %q: %v", data, err)
	}
}

func TestResolveEngineVersion(t *testing.T) {
	t.Setenv("BETTERLEAKS_RELEASE_TAG", "")
	if got := resolveEngineVersion(t.TempDir()); got != "dev" {
		t.Fatalf("non-git dir: got %q, want %q", got, "dev")
	}

	repo := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "--quiet")
	git("config", "user.name", "Test")
	git("config", "user.email", "test@example.com")
	tracked := filepath.Join(repo, "file.txt")
	if err := os.WriteFile(tracked, []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "file.txt")
	git("commit", "--quiet", "-m", "initial")

	if got := resolveEngineVersion(repo); got != "dev" {
		t.Fatalf("untagged repo: got %q, want %q", got, "dev")
	}

	git("tag", "v1.9.0")
	if got := resolveEngineVersion(repo); got != "dev" {
		t.Fatalf("non-v2 tag: got %q, want %q", got, "dev")
	}

	git("tag", "v2.0.0-rc.17")
	if got := resolveEngineVersion(repo); got != "2.0.0-rc.17" {
		t.Fatalf("exact rc tag: got %q, want %q", got, "2.0.0-rc.17")
	}

	// Untracked files do not taint a clean release checkout.
	if err := os.WriteFile(filepath.Join(repo, "untracked.tmp"), []byte("scratch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := resolveEngineVersion(repo); got != "2.0.0-rc.17" {
		t.Fatalf("exact tag with untracked file: got %q, want %q", got, "2.0.0-rc.17")
	}

	// Modifying a tracked file makes it a dev build.
	if err := os.WriteFile(tracked, []byte("dirty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := resolveEngineVersion(repo); got != "dev" {
		t.Fatalf("dirty tracked file on tag: got %q, want %q", got, "dev")
	}

	// Commit after a clean v2.0.0 tag must report dev, never v2.0.0-1-g<sha>.
	git("checkout", "--", "file.txt")
	git("tag", "v2.0.0")
	for _, version := range []string{"2.0.0", "2.0.0-rc.17"} {
		t.Setenv("BETTERLEAKS_RELEASE_TAG", "v"+version)
		if got := resolveEngineVersion(repo); got != version {
			t.Fatalf("both tags at HEAD: got %q, want %q", got, version)
		}
	}
	t.Setenv("BETTERLEAKS_RELEASE_TAG", "")
	if err := os.WriteFile(tracked, []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "file.txt")
	git("commit", "--quiet", "-m", "post-release")
	if got := resolveEngineVersion(repo); got != "dev" {
		t.Fatalf("commit after v2.0.0 tag: got %q, want %q", got, "dev")
	}
}
