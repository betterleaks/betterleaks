//nolint:exhaustruct // Fixtures specify only the fields relevant to the scenario.
package gogit

import (
	"compress/zlib"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/stretchr/testify/require"
)

func TestRevisionObjectDisambiguation(t *testing.T) {
	for _, format := range []gitobj.ObjectFormat{gitobj.SHA1, gitobj.SHA256} {
		t.Run(string(format), func(t *testing.T) {
			repo := t.TempDir()
			gitFixture(t, repo, "init", "-q", "-b", "main", "--object-format="+string(format))
			tree := gitInput(t, repo, nil, "mktree")
			// Birthday search gives two real commit IDs with the same four
			// digits without depending on the current time or Git version.
			seen := make(map[string]string)
			var first, second, prefix string
			hash := func(kind gitobj.ObjectType, raw string) string {
				h := gitobj.NewHasher(format, kind, int64(len(raw)))
				h.Write([]byte(raw))
				return h.Sum().String()
			}
			for n := range 10000 {
				raw := fmt.Sprintf("tree %s\nauthor T <t@example.test> 1000000000 +0000\ncommitter T <t@example.test> 1000000000 +0000\n\ncommit %d\n", tree, n)
				id := hash(gitobj.CommitObject, raw)
				if previous, ok := seen[id[:4]]; ok {
					first, second, prefix = previous, raw, id[:4]
					break
				}
				seen[id[:4]] = raw
			}
			require.NotEmpty(t, prefix)
			write := func(kind gitobj.ObjectType, raw, objects string) string {
				t.Helper()
				id := hash(kind, raw)
				path := filepath.Join(objects, id[:2], id[2:])
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
				f, err := os.Create(path)
				require.NoError(t, err)
				w := zlib.NewWriter(f)
				_, err = fmt.Fprintf(w, "%s %d\x00%s", kind, len(raw), raw)
				require.NoError(t, err)
				require.NoError(t, w.Close())
				require.NoError(t, f.Close())
				return id
			}
			objects := filepath.Join(repo, ".git", "objects")
			id := write(gitobj.CommitObject, first, objects)
			gitFixture(t, repo, "update-ref", "refs/heads/main", id)
			var blob string
			for n := range 2_000_000 {
				raw := fmt.Sprintf("blob %d\n%s", n, strings.Repeat("x", 1024))
				if strings.HasPrefix(hash(gitobj.BlobObject, raw), prefix) {
					blob = write(gitobj.BlobObject, raw, objects)
					break
				}
			}
			require.NotEmpty(t, blob)
			gitFixture(t, repo, "update-ref", "refs/heads/"+blob, id)
			missing := strings.Repeat("f", len(id))
			gitFixture(t, repo, "update-ref", "refs/heads/"+missing, id)
			for _, packed := range []bool{false, true} {
				if packed {
					// Duplicate objects across packs and loose storage are one match.
					gitInput(t, repo, []byte(id+"\n"), "pack-objects", ".git/objects/pack/pack")
					gitInput(t, repo, []byte(id+"\n"+blob+"\n"), "pack-objects", ".git/objects/pack/pack")
				}
				r, close, err := (&Source{RepoPath: repo}).open(t.Context())
				require.NoError(t, err)
				r.Storer.(*objectStorage).limit = 256 // Non-commit candidates exceed the reconstruction budget.
				got, err := r.ResolveRevision(gitobj.Revision(prefix))
				require.NoError(t, err, "one commit plus a matching blob still identifies a unique commit")
				require.Equal(t, id, got.String())
				require.Equal(t, id, gitFixture(t, repo, "rev-parse", "--verify", prefix+"^{commit}"))
				for _, name := range []string{blob, missing} {
					_, err := r.ResolveRevision(gitobj.Revision(name))
					require.Error(t, err, "a full object ID must not fall through to a same-named branch")
					got, err := r.ResolveRevision(gitobj.Revision("refs/heads/" + name))
					require.NoError(t, err, "explicit ref names remain usable")
					require.Equal(t, id, got.String())
				}
				close()
			}

			// The second commit lives only in an alternate: ambiguity checks
			// must span every store, not stop at the first pack's match.
			alternate := filepath.Join(repo, "alternate")
			write(gitobj.CommitObject, second, alternate)
			require.NoError(t, os.WriteFile(filepath.Join(objects, "info", "alternates"), []byte(alternate+"\n"), 0600))
			r, close, err := (&Source{RepoPath: repo}).open(t.Context())
			require.NoError(t, err)
			defer close()
			_, err = r.ResolveRevision(gitobj.Revision(prefix))
			require.ErrorContains(t, err, "ambiguous revision")
			cmd := exec.Command("git", "-C", repo, "rev-parse", "--verify", prefix+"^{commit}")
			cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
			out, err := cmd.CombinedOutput()
			require.Error(t, err)
			require.Contains(t, string(out), "ambiguous")
		})
	}
}

func TestShortRevisionIgnoresUnrelatedObjects(t *testing.T) {
	for _, packed := range []bool{false, true} {
		repo := initRepo(t)
		id := commitFile(t, repo, "file", "TOKEN_SHORT_REVISION\n", "initial")
		if packed {
			gitFixture(t, repo, "repack", "-adq")
		}
		unrelated := "00"
		if id[0] == '0' {
			unrelated = "ff"
		}
		path := filepath.Join(repo, ".git", "objects", unrelated)
		require.NoError(t, os.RemoveAll(path))
		require.NoError(t, os.WriteFile(path, []byte("not a directory"), 0600))
		r, close, err := (&Source{RepoPath: repo}).open(t.Context())
		require.NoError(t, err)
		defer close()
		got, err := r.ResolveRevision(gitobj.Revision(id[:1]))
		require.NoError(t, err, "one-nibble lookups must not enumerate unrelated fanout directories")
		require.Equal(t, id, got.String())
	}
}

func TestRevisionIgnoresUnrelatedReferences(t *testing.T) {
	for _, packed := range []bool{false, true} {
		repo := initRepo(t)
		commitFile(t, repo, "file", "TOKEN_SELECTED_REVISION\n", "initial")
		if packed {
			gitFixture(t, repo, "pack-refs", "--all")
		}
		for _, bad := range []struct{ name, value string }{
			{"main.lock", ""}, {"main.lock", "in progress"},
			{"unrelated", "not a hash"}, {"unrelated", "ref: ../../../outside"},
		} {
			path := filepath.Join(repo, ".git", "refs", "heads", bad.name)
			require.NoError(t, os.WriteFile(path, []byte(bad.value), 0600))
			require.Equal(t, map[string]string{"TOKEN_SELECTED_REVISION\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo, Revision: "HEAD"})))
			require.NoError(t, os.Remove(path))
		}
	}
}

func TestNonHexRevisionIgnoresUnrelatedObjects(t *testing.T) {
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			repo := t.TempDir()
			gitFixture(t, repo, "init", "-q", "-b", "main", "--object-format="+format)
			gitFixture(t, repo, "config", "user.name", "Test")
			gitFixture(t, repo, "config", "user.email", "test@example.test")
			id := commitFile(t, repo, "file", "TOKEN_SELECTED_REVISION\n", "initial")
			// The commit has at most three loose fanout directories. Use an
			// unused one to model an unrelated unreadable object directory.
			var prefix string
			for _, candidate := range []string{"ab", "cd", "ef", "12"} {
				path := filepath.Join(repo, ".git", "objects", candidate)
				if _, err := os.Stat(path); os.IsNotExist(err) {
					prefix = candidate
					require.NoError(t, os.WriteFile(path, []byte("not a directory"), 0600))
					break
				}
			}
			require.NotEmpty(t, prefix)
			for _, name := range []string{"z", prefix + "z"} {
				gitFixture(t, repo, "update-ref", "refs/heads/"+name, id)
				require.Equal(t, map[string]string{"TOKEN_SELECTED_REVISION\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo, Revision: name})))
			}
		})
	}
}

func TestPseudoRefsAndShortObjectIDs(t *testing.T) {
	for _, refFormat := range refFormats(t) {
		for _, format := range []string{"sha1", "sha256"} {
			t.Run(refFormat+"/"+format, func(t *testing.T) {
				repo := t.TempDir()
				gitFixture(t, repo, initArgs(refFormat, "-b", "main", "--object-format="+format)...)
				gitFixture(t, repo, "config", "user.name", "Test")
				gitFixture(t, repo, "config", "user.email", "test@example.test")
				id := commitFile(t, repo, "file", "TOKEN_PSEUDO_REF\n", "initial")

				// Native Git and main prefer the object over a same-named ref, even if
				// that ref is malformed. Full hashes must not consult unrelated refs.
				if refFormat == "files" {
					require.NoError(t, os.WriteFile(filepath.Join(repo, ".git", "refs", "heads", id), []byte("broken"), 0600))
					require.Equal(t, map[string]string{"TOKEN_PSEUDO_REF\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo, Revision: id})))
					require.NoError(t, os.Remove(filepath.Join(repo, ".git", "refs", "heads", id)))
				} else {
					require.Equal(t, map[string]string{"TOKEN_PSEUDO_REF\n": "file:1"}, textOccurrences(collect(t, &Source{RepoPath: repo, Revision: id})))
				}

				// Real git fetch writes FETCH_HEAD with trailing tab-separated metadata.
				upstream := t.TempDir()
				gitFixture(t, upstream, initArgs(refFormat, "-b", "main", "--object-format="+format)...)
				gitFixture(t, upstream, "config", "user.name", "Upstream")
				gitFixture(t, upstream, "config", "user.email", "upstream@example.test")
				fetchedID := commitFile(t, upstream, "fetched", "TOKEN_FETCHED\n", "upstream")
				gitFixture(t, repo, "fetch", "-q", upstream, "main")

				// Octopus MERGE_HEAD has multiple OID lines; line 1 wins.
				mergeCommit := commitFile(t, repo, "merge", "TOKEN_MERGE\n", "merge")
				gitFixture(t, repo, "reset", "--hard", id)

				// Real git reset --hard writes ORIG_HEAD in the ref backend (reftable in reftable mode).
				origCommit := commitFile(t, repo, "orig", "TOKEN_ORIG\n", "orig")
				gitFixture(t, repo, "reset", "--hard", id)
				require.Equal(t, origCommit, gitFixture(t, repo, "rev-parse", "ORIG_HEAD"))

				// Write MERGE_HEAD after reset because git reset clears MERGE_HEAD.
				require.NoError(t, os.WriteFile(filepath.Join(repo, ".git", "MERGE_HEAD"), []byte(mergeCommit+"\n"+id+"\n"), 0600))

				// Linked worktree keeps its own FETCH_HEAD and MERGE_HEAD in its gitDir.
				linked := filepath.Join(t.TempDir(), "linked")
				gitFixture(t, repo, "worktree", "add", "--detach", linked, id)
				wtCommit := commitFile(t, linked, "wt", "TOKEN_WT_PSEUDO\n", "wt")
				gitFixture(t, linked, "reset", "--hard", id)
				wtFetchHead := gitFixture(t, linked, "rev-parse", "--git-path", "FETCH_HEAD")
				wtMergeHead := gitFixture(t, linked, "rev-parse", "--git-path", "MERGE_HEAD")
				require.NoError(t, os.WriteFile(wtFetchHead, []byte(wtCommit+"\tnot-for-merge\tbranch 'wt' of local\n"), 0600))
				require.NoError(t, os.WriteFile(wtMergeHead, []byte(wtCommit+"\n"+id+"\n"), 0600))

				for _, packed := range []bool{false, true} {
					if packed {
						gitFixture(t, repo, "repack", "-adq")
					}
					t.Run(fmt.Sprintf("packed=%v", packed), func(t *testing.T) {
						t.Setenv("PATH", t.TempDir())
						require.Equal(t, map[string]string{"TOKEN_PSEUDO_REF\n": "file:1", "TOKEN_ORIG\n": "orig:1"}, textOccurrences(collect(t, &Source{RepoPath: repo, Revision: "ORIG_HEAD"})))
						require.Equal(t, map[string]string{"TOKEN_FETCHED\n": "fetched:1"}, textOccurrences(collect(t, &Source{RepoPath: repo, Revision: "FETCH_HEAD"})))
						require.Equal(t, map[string]string{"TOKEN_PSEUDO_REF\n": "file:1", "TOKEN_MERGE\n": "merge:1"}, textOccurrences(collect(t, &Source{RepoPath: repo, Revision: "MERGE_HEAD"})))
						require.Equal(t, map[string]string{"TOKEN_PSEUDO_REF\n": "file:1", "TOKEN_WT_PSEUDO\n": "wt:1"}, textOccurrences(collect(t, &Source{RepoPath: linked, Revision: "FETCH_HEAD"})))
						require.Equal(t, map[string]string{"TOKEN_PSEUDO_REF\n": "file:1", "TOKEN_WT_PSEUDO\n": "wt:1"}, textOccurrences(collect(t, &Source{RepoPath: linked, Revision: "MERGE_HEAD"})))

						r, cleanup, err := (&Source{RepoPath: repo}).open(t.Context())
						require.NoError(t, err)
						defer cleanup()
						gotFetch, err := r.ResolveRevision("FETCH_HEAD")
						require.NoError(t, err)
						require.Equal(t, fetchedID, gotFetch.String())
						for n := 1; n <= 3; n++ {
							// Disambiguate against unique prefixes if short prefix collides.
							got, err := r.ResolveRevision(gitobj.Revision(id[:n]))
							if err != nil && strings.Contains(err.Error(), "ambiguous revision") {
								continue
							}
							require.NoError(t, err)
							require.Equal(t, id, got.String())
						}
					})
				}

				// 0-byte FETCH_HEAD is treated as not found; oversized (>1 MiB) valid
				// FETCH_HEAD resolves line 1 cleanly; malformed contents fail.
				t.Run("pseudoref-edge-cases", func(t *testing.T) {
					t.Setenv("PATH", t.TempDir())
					fetchPath := filepath.Join(repo, ".git", "FETCH_HEAD")
					require.NoError(t, os.WriteFile(fetchPath, nil, 0600))
					r, cleanup, err := (&Source{RepoPath: repo}).open(t.Context())
					require.NoError(t, err)
					defer cleanup()
					_, err = r.Storer.Reference("FETCH_HEAD")
					require.ErrorIs(t, err, gitobj.ErrReferenceNotFound)

					// >1 MiB FETCH_HEAD (e.g. git fetch --all on a repo with >10k refs).
					line := id + "\tnot-for-merge\tbranch 'main' of https://example.test/repo\n"
					bigFetch := strings.Repeat(line, (1<<20)/len(line)+16)
					require.Greater(t, len(bigFetch), 1<<20)
					require.NoError(t, os.WriteFile(fetchPath, []byte(bigFetch), 0600))
					gotBig, err := r.Storer.Reference("FETCH_HEAD")
					require.NoError(t, err)
					require.Equal(t, id, gotBig.Hash().String())

					for _, bad := range []string{
						"not-a-hash\n",
						" " + id + "\n",
						"ref: refs/heads/main\n",
						id[:len(id)-1] + "\n",
						id + "a\n",
					} {
						require.NoError(t, os.WriteFile(fetchPath, []byte(bad), 0600))
						_, err = r.Storer.Reference("FETCH_HEAD")
						require.ErrorContains(t, err, "invalid Git ref FETCH_HEAD", "input %q", bad)
					}
				})
			})
		}
	}
}

func TestResolveRevisionAgainstGit(t *testing.T) {
	for _, refFormat := range refFormats(t) {
		for _, format := range []string{"sha1", "sha256"} {
			t.Run(refFormat+"/"+format, func(t *testing.T) {
				dir := t.TempDir()
				gitFixture(t, dir, initArgs(refFormat, "-b", "main", "--object-format="+format)...)
				gitFixture(t, dir, "config", "user.name", "Test")
				gitFixture(t, dir, "config", "user.email", "test@example.test")
				commitFile(t, dir, "a", "one\n", "initial")
				commitFile(t, dir, "a", "two\n", "!important fix")
				commitFile(t, dir, "a", "three\n", "last")
				gitFixture(t, dir, "tag", "-am", "release", "release")
				gitFixture(t, dir, "tag", "light")
				gitFixture(t, dir, "branch", "üñicode")
				gitFixture(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
				gitFixture(t, dir, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
				gitFixture(t, dir, "pack-refs", "--all")
				gitFixture(t, dir, "repack", "-adq")
				id := gitFixture(t, dir, "rev-parse", "HEAD")
				revs := []string{"HEAD", "@", "main", "heads/main", "refs/heads/main", "release", "release^{}", "release^{commit}", "light", "üñicode", "origin", "origin/main", "HEAD^", "HEAD^^", "HEAD~", "HEAD~2", "HEAD~^", "HEAD^0", "HEAD~0", "HEAD^{/initial}", "HEAD^{/!-last}", "HEAD^{/!!important}", id, id[:8], id[:9]}
				expected := make(map[string]string, len(revs))
				for _, rev := range revs {
					expected[rev] = gitFixture(t, dir, "rev-parse", rev+"^{commit}")
				}
				t.Setenv("PATH", t.TempDir())
				r, cleanup, err := (&Source{RepoPath: dir}).open(t.Context())
				require.NoError(t, err)
				defer cleanup()
				for _, rev := range []string{strings.ToUpper(id), strings.ToUpper(id[:8]), strings.ToUpper(id[:9])} {
					got, err := r.ResolveRevision(gitobj.Revision(rev))
					require.NoError(t, err)
					require.Equal(t, id, got.String())
				}
				for _, rev := range revs {
					t.Run(rev, func(t *testing.T) {
						got, err := r.ResolveRevision(gitobj.Revision(rev))
						require.NoError(t, err)
						require.Equal(t, expected[rev], got.String())
					})
				}
				for _, rev := range []string{"", "missing", "HEAD^2", "HEAD~3", "HEAD^{/missing}", "HEAD^{/!reserved}", "HEAD^{/[}", "HEAD^{", "HEAD~x", "HEAD^999999999999999999999"} {
					_, err := r.ResolveRevision(gitobj.Revision(rev))
					require.Error(t, err, rev)
				}
			})
		}
	}
}
