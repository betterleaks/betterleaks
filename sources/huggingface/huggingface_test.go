package huggingface

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/betterleaks/betterleaks/v2/internal/httpclient"
	"github.com/betterleaks/betterleaks/v2/sources"
)

func TestParseHuggingFaceURL(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    *ParsedURL
		wantErr bool
	}{
		{
			name: "owner",
			raw:  "https://huggingface.co/acme",
			want: &ParsedURL{Scheme: "https", Host: "huggingface.co", Kind: "owner", Owner: "acme"},
		},
		{
			name: "model",
			raw:  "https://huggingface.co/acme/model",
			want: &ParsedURL{Scheme: "https", Host: "huggingface.co", Kind: "repo", Owner: "acme", Name: "model", Type: RepoKindModel},
		},
		{
			name: "dataset",
			raw:  "https://huggingface.co/datasets/acme/data.git",
			want: &ParsedURL{Scheme: "https", Host: "huggingface.co", Kind: "repo", Owner: "acme", Name: "data", Type: RepoKindDataset},
		},
		{
			name: "space",
			raw:  "https://huggingface.co/spaces/acme/demo",
			want: &ParsedURL{Scheme: "https", Host: "huggingface.co", Kind: "repo", Owner: "acme", Name: "demo", Type: RepoKindSpace},
		},
		{
			name: "bucket web",
			raw:  "https://huggingface.co/buckets/acme/logs/prod",
			want: &ParsedURL{Scheme: "https", Host: "huggingface.co", Kind: "bucket", Owner: "acme", Name: "logs", Prefix: "prod"},
		},
		{
			name: "bucket hf",
			raw:  "hf://buckets/acme/logs/prod",
			want: &ParsedURL{Scheme: "hf", Host: "buckets", Kind: "bucket", Owner: "acme", Name: "logs", Prefix: "prod"},
		},
		{name: "bad scheme", raw: "ftp://huggingface.co/acme/model", wantErr: true},
		{name: "root", raw: "https://huggingface.co/", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseURL(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if *got != *tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestHuggingFaceResolveResources_DefaultsToRepos(t *testing.T) {
	src := &Source{URL: "https://huggingface.co/acme/model"}
	if err := src.resolveResources(); err != nil {
		t.Fatalf("resolveResources: %v", err)
	}
	if !src.resources.Has(ResourceTypeRepos) {
		t.Fatalf("expected repos to be enabled by default")
	}
	if src.resources.Has(ResourceTypeDiscussions) || src.resources.Has(ResourceTypePRs) {
		t.Fatalf("community resources should be opt-in, got %v", src.resources)
	}
}

func TestHuggingFaceResolveResources_BucketTargetDefaultsToBuckets(t *testing.T) {
	src := &Source{URL: "hf://buckets/acme/logs"}
	if err := src.resolveResources(); err != nil {
		t.Fatalf("resolveResources: %v", err)
	}
	if !src.resources.Has(ResourceTypeBuckets) {
		t.Fatalf("expected buckets to be enabled for bucket target")
	}
	if src.resources.Has(ResourceTypeRepos) {
		t.Fatalf("bucket target should not default to repos, got %v", src.resources)
	}
}

func TestHuggingFaceEnumerateRepos_PaginatesAndDedupeTyped(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	firstReceived := make(chan struct{})
	var authHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader = r.Header.Get("Authorization")
		switch {
		case r.URL.Path == "/api/models" && r.URL.Query().Get("cursor") == "":
			w.Header().Set("Link", "<"+serverURL(r)+"/api/models?cursor=next>; rel=\"next\"")
			_, _ = w.Write([]byte(`[{"modelId":"acme/model"}]`))
		case r.URL.Path == "/api/models":
			select {
			case <-firstReceived:
			case <-r.Context().Done():
				return
			}
			_, _ = w.Write([]byte(`[{"id":"acme/model"}]`))
		case r.URL.Path == "/api/datasets":
			_, _ = w.Write([]byte(`[{"id":"acme/model"}]`))
		case r.URL.Path == "/api/spaces":
			_, _ = w.Write([]byte(`[{"id":"acme/space"}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	base := mustParseURL(t, server.URL+"/")
	src := &Source{
		Token:      "secret",
		URL:        server.URL + "/acme",
		baseURL:    base,
		restRetry:  httpclient.NewRetryTransport(nil),
		httpClient: httpclient.NewAuthenticatedClient("secret", http.DefaultTransport, base.Host),
	}
	target, err := ParseURL(src.URL)
	if err != nil {
		t.Fatal(err)
	}
	ch, errCh := src.enumerateRepos(ctx, target)
	var got []huggingFaceRepo
	for repo := range ch {
		if len(got) == 0 {
			close(firstReceived)
		}
		got = append(got, repo)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("enumerateRepos: %v", err)
	}
	if authHeader != "Bearer secret" {
		t.Fatalf("Authorization = %q", authHeader)
	}
	if len(got) != 3 {
		t.Fatalf("got %d repos: %+v", len(got), got)
	}
	wantKeys := map[string]bool{"model:acme/model": true, "dataset:acme/model": true, "space:acme/space": true}
	for _, repo := range got {
		if !wantKeys[repo.CanonicalKey()] {
			t.Fatalf("unexpected repo key %q", repo.CanonicalKey())
		}
	}
}

func TestHuggingFacePaginateRejectsCrossHostNextLink(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<https://evil.example/api/models?cursor=next>; rel="next"`)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()

	src := &Source{
		baseURL:    mustParseURL(t, server.URL+"/"),
		restRetry:  httpclient.NewRetryTransport(nil),
		httpClient: http.DefaultClient,
	}
	err := src.paginateJSON(context.Background(), mustParseURL(t, server.URL+"/api/models"), func([]byte) error {
		return nil
	})
	if err == nil {
		t.Fatal("expected cross-host pagination link to fail")
	}
	if !strings.Contains(err.Error(), "unexpected host") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestHuggingFacePaginateAllowsRelativeNextLink(t *testing.T) {
	var pages int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages++
		if r.URL.Query().Get("cursor") == "" {
			w.Header().Set("Link", `</api/models?cursor=next>; rel="next"`)
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()

	src := &Source{
		baseURL:    mustParseURL(t, server.URL+"/"),
		restRetry:  httpclient.NewRetryTransport(nil),
		httpClient: http.DefaultClient,
	}
	err := src.paginateJSON(context.Background(), mustParseURL(t, server.URL+"/api/models"), func([]byte) error {
		return nil
	})
	if err != nil {
		t.Fatalf("paginateJSON: %v", err)
	}
	if pages != 2 {
		t.Fatalf("got %d pages, want 2", pages)
	}
}

func TestHuggingFaceScanRepoPropagatesGitError(t *testing.T) {
	src := &Source{
		resources: resourceSet{ResourceTypeRepos: true},
		baseURL:   mustParseURL(t, "bad://huggingface.invalid/"),
	}
	err := src.scanRepo(context.Background(), huggingFaceRepo{Kind: RepoKindModel, Owner: "acme", Name: "model"}, func(sources.Fragment, error) error {
		return nil
	})
	if err == nil {
		t.Fatal("expected git scan error")
	}
}

func TestHuggingFaceEnumerateBuckets(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/buckets/acme" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`[{"id":"acme/logs","private":true,"size":12,"total_files":2}]`))
	}))
	defer server.Close()

	src := &Source{
		URL:        server.URL + "/acme",
		baseURL:    mustParseURL(t, server.URL+"/"),
		restRetry:  httpclient.NewRetryTransport(nil),
		httpClient: http.DefaultClient,
	}
	target, err := ParseURL(src.URL)
	if err != nil {
		t.Fatal(err)
	}
	ch, errCh := src.enumerateBuckets(context.Background(), target)
	var got []huggingFaceBucket
	for bucket := range ch {
		got = append(got, bucket)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("enumerateBuckets: %v", err)
	}
	if len(got) != 1 || got[0].ID() != "acme/logs" || !got[0].Private {
		t.Fatalf("unexpected buckets: %+v", got)
	}
}

func TestHuggingFaceBucketPaginationAndScan(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	downloaded := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/buckets/acme/logs/tree":
			if r.URL.Query().Get("cursor") == "next" {
				select {
				case <-downloaded:
					_, _ = w.Write([]byte(`[]`))
				case <-r.Context().Done():
				}
				return
			}
			w.Header().Set("Link", "<"+serverURL(r)+"/api/buckets/acme/logs/tree?cursor=next>; rel=\"next\"")
			if r.URL.Query().Get("prefix") != "prod" || r.URL.Query().Get("recursive") != "true" {
				t.Fatalf("unexpected query: %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`[{"type":"file","path":"prod/secret.txt","size":28,"lastModified":"2026-01-02T03:04:05Z","xetHash":"abc"}]`))
		case "/buckets/acme/logs/resolve/prod/secret.txt":
			close(downloaded)
			_, _ = w.Write([]byte("token=AKIALALEMEL33243OLIA\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	src := &Source{
		Token:      "secret",
		URL:        "hf://buckets/acme/logs/prod",
		baseURL:    mustParseURL(t, server.URL+"/"),
		restRetry:  httpclient.NewRetryTransport(nil),
		httpClient: httpclient.NewAuthenticatedClient("secret", http.DefaultTransport, strings.TrimPrefix(server.URL, "http://")),
	}
	var fragments []sources.Fragment
	err := src.Fragments(ctx, func(fragment sources.Fragment, err error) error {
		if err != nil {
			return err
		}
		fragments = append(fragments, fragment)
		return nil
	})
	if err != nil {
		t.Fatalf("scanBucket: %v", err)
	}
	if len(fragments) != 1 {
		t.Fatalf("got %d fragments", len(fragments))
	}
	if fragments[0].Attr(sources.AttrResource) != ResourceBucket {
		t.Fatalf("resource = %q", fragments[0].Attr(sources.AttrResource))
	}
	if fragments[0].Attr(AttrBucketPath) != "prod/secret.txt" {
		t.Fatalf("bucket path = %q", fragments[0].Attr(AttrBucketPath))
	}
	if fragments[0].Attr(AttrBucketSize) != "28" {
		t.Fatalf("bucket size = %q", fragments[0].Attr(AttrBucketSize))
	}
	if !strings.Contains(fragments[0].Raw, "AKIALALEMEL33243OLIA") {
		t.Fatalf("raw fragment missing token: %q", fragments[0].Raw)
	}
}

func TestHuggingFaceScanBucketSkipsPrefilteredObjectBeforeDownload(t *testing.T) {
	var downloaded bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/buckets/acme/logs/tree":
			_, _ = w.Write([]byte(`[{"type":"file","path":"prod/skip.txt","size":28}]`))
		case "/buckets/acme/logs/resolve/prod/skip.txt":
			downloaded = true
			_, _ = w.Write([]byte("secret\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	src := &Source{
		URL:        "hf://buckets/acme/logs/prod",
		baseURL:    mustParseURL(t, server.URL+"/"),
		restRetry:  httpclient.NewRetryTransport(nil),
		httpClient: http.DefaultClient,
		Prefilter: func(attrs map[string]string) bool {
			return attrs[AttrBucketPath] == "prod/skip.txt"
		},
	}
	var fragments []sources.Fragment
	err := src.scanBucket(context.Background(), huggingFaceBucket{Owner: "acme", Name: "logs", Prefix: "prod"}, func(fragment sources.Fragment, err error) error {
		if err != nil {
			return err
		}
		fragments = append(fragments, fragment)
		return nil
	})
	if err != nil {
		t.Fatalf("scanBucket: %v", err)
	}
	if downloaded {
		t.Fatal("prefiltered object should not be downloaded")
	}
	if len(fragments) != 0 {
		t.Fatalf("got %d fragments", len(fragments))
	}
}

func TestHuggingFaceListDiscussionsDecodesEnvelope(t *testing.T) {
	var pages int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/models/acme/model/discussions" {
			http.NotFound(w, r)
			return
		}
		pages++
		if r.URL.Query().Get("cursor") == "" {
			w.Header().Set("Link", `</api/models/acme/model/discussions?cursor=next>; rel="next"`)
			_, _ = w.Write([]byte(`{"discussions":[{"num":1,"title":"first","isPullRequest":false}],"count":2}`))
			return
		}
		_, _ = w.Write([]byte(`{"discussions":[{"num":2,"title":"second","isPullRequest":true}],"count":2}`))
	}))
	defer server.Close()

	src := &Source{
		baseURL:    mustParseURL(t, server.URL+"/"),
		restRetry:  httpclient.NewRetryTransport(nil),
		httpClient: http.DefaultClient,
	}
	var got []huggingFaceDiscussion
	err := src.streamDiscussions(context.Background(), huggingFaceRepo{Kind: RepoKindModel, Owner: "acme", Name: "model"}, func(discussion huggingFaceDiscussion) error {
		got = append(got, discussion)
		return nil
	})
	if err != nil {
		t.Fatalf("streamDiscussions: %v", err)
	}
	if pages != 2 {
		t.Fatalf("got %d pages, want 2", pages)
	}
	if len(got) != 2 {
		t.Fatalf("got %d discussions: %+v", len(got), got)
	}
	if got[0].Num != 1 || got[0].Title != "first" || got[0].IsPullRequest {
		t.Fatalf("unexpected first discussion: %+v", got[0])
	}
	if got[1].Num != 2 || got[1].Title != "second" || !got[1].IsPullRequest {
		t.Fatalf("unexpected second discussion: %+v", got[1])
	}
}

func TestHuggingFaceEmitDiscussionEvents(t *testing.T) {
	src := &Source{baseURL: mustParseURL(t, "https://huggingface.co/")}
	repo := huggingFaceRepo{Kind: RepoKindModel, Owner: "acme", Name: "model"}
	detail := huggingFaceDiscussionDetails{Num: 7, IsPullRequest: true}
	detail.Events = []huggingFaceDiscussionEvent{{ID: "abc"}}
	detail.Events[0].Data.Latest.Raw = "token=AKIALALEMEL33243OLIA"
	detail.Events[0].Author = map[string]any{"name": "alice"}

	var fragments []sources.Fragment
	err := src.emitDiscussionEvents(context.Background(), repo, detail, func(fragment sources.Fragment, err error) error {
		if err != nil {
			return err
		}
		fragments = append(fragments, fragment)
		return nil
	})
	if err != nil {
		t.Fatalf("emitDiscussionEvents: %v", err)
	}
	if len(fragments) != 1 {
		t.Fatalf("got %d fragments", len(fragments))
	}
	if fragments[0].Attr(sources.AttrResource) != ResourceComment {
		t.Fatalf("resource = %q", fragments[0].Attr(sources.AttrResource))
	}
	if fragments[0].Attr(AttrCommunityResource) != ResourcePR {
		t.Fatalf("community resource = %q", fragments[0].Attr(AttrCommunityResource))
	}
	if fragments[0].Attr(AttrAuthor) != "alice" {
		t.Fatalf("author = %q", fragments[0].Attr(AttrAuthor))
	}
}

func TestHuggingFaceIsExcluded(t *testing.T) {
	src := &Source{ExcludeRepos: []string{"acme/test-*", "OTHER/abandoned"}}
	cases := map[string]bool{
		"acme/test-model":  true,
		"other/abandoned":  true,
		"acme/keep":        false,
		"someone/anything": false,
	}
	for name, want := range cases {
		if got := src.isExcluded(name); got != want {
			t.Fatalf("isExcluded(%q) = %v, want %v", name, got, want)
		}
	}
}

func serverURL(r *http.Request) string {
	return "http://" + r.Host
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

//nolint:exhaustruct // Fixtures specify only the options relevant to the scenario.
func TestHuggingFace_scanMetadata(t *testing.T) {
	noop := func(sources.Fragment, error) error { return nil }
	repo := huggingFaceRepo{Kind: RepoKindModel, Owner: "acme", Name: "model"}

	t.Run("prefiltered repo", func(t *testing.T) {
		ctx, collect := sources.WithMetadata(t.Context())
		s := &Source{
			baseURL:   mustParseURL(t, "https://huggingface.co"),
			Prefilter: func(attrs map[string]string) bool { return attrs[sources.AttrResource] == ResourceRepo },
			resources: resourceSet{ResourceTypeRepos: true},
		}
		if err := s.scanRepo(ctx, repo, noop); err != nil {
			t.Fatalf("scanRepo: %v", err)
		}
		got := collect()
		if got["huggingface.repos_skipped"] != int64(1) || len(got) != 1 {
			t.Fatalf("metadata = %v, want huggingface.repos_skipped=1", got)
		}
	})

	t.Run("failed bucket", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
		}))
		defer srv.Close()
		ctx, collect := sources.WithMetadata(t.Context())
		s := &Source{
			URL:       srv.URL,
			baseURL:   mustParseURL(t, srv.URL),
			resources: resourceSet{ResourceTypeBuckets: true},
		}
		if err := s.ensureClient(); err != nil {
			t.Fatalf("ensureClient: %v", err)
		}
		bucket := huggingFaceBucket{Owner: "acme", Name: "logs"}
		if err := s.scanBucket(ctx, bucket, noop); err == nil {
			t.Fatal("expected error from 400 server")
		}
		got := collect()
		if got["huggingface.buckets_scanned"] != int64(1) || got["huggingface.buckets_failed"] != int64(1) {
			t.Fatalf("metadata = %v, want scanned=1 failed=1", got)
		}
	})

	t.Run("canceled bucket", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		ctx, collect := sources.WithMetadata(ctx)
		s := &Source{
			URL:       srv.URL,
			baseURL:   mustParseURL(t, srv.URL),
			resources: resourceSet{ResourceTypeBuckets: true},
		}
		if err := s.ensureClient(); err != nil {
			t.Fatalf("ensureClient: %v", err)
		}
		bucket := huggingFaceBucket{Owner: "acme", Name: "logs"}
		if err := s.scanBucket(ctx, bucket, noop); err == nil {
			t.Fatal("expected cancellation error")
		}
		got := collect()
		if got["huggingface.buckets_scanned"] != int64(1) || got["huggingface.buckets_failed"] != nil {
			t.Fatalf("metadata = %v, want scanned=1 without failed", got)
		}
	})

	t.Run("listing failure cancels active download", func(t *testing.T) {
		downloadStarted := make(chan struct{})
		var once sync.Once
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/buckets/acme/logs/tree":
				if r.URL.Query().Get("cursor") == "" {
					w.Header().Set("Link", `</api/buckets/acme/logs/tree?cursor=page2>; rel="next"`)
					_, _ = w.Write([]byte(`[{"type":"file","path":"a.txt","size":12}]`))
					return
				}
				select {
				case <-downloadStarted:
				case <-r.Context().Done():
					return
				}
				w.WriteHeader(http.StatusBadRequest)
			case "/buckets/acme/logs/resolve/a.txt":
				once.Do(func() { close(downloadStarted) })
				<-r.Context().Done()
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		ctx, collect := sources.WithMetadata(t.Context())
		s := &Source{
			URL:       srv.URL,
			baseURL:   mustParseURL(t, srv.URL),
			resources: resourceSet{ResourceTypeBuckets: true},
		}
		if err := s.ensureClient(); err != nil {
			t.Fatalf("ensureClient: %v", err)
		}
		err := s.scanBucket(ctx, huggingFaceBucket{Owner: "acme", Name: "logs"}, noop)
		if err == nil {
			t.Fatal("expected bucket listing error")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected joined error to include context.Canceled from canceled download, got: %v", err)
		}
		got := collect()
		if got["huggingface.buckets_scanned"] != int64(1) || got["huggingface.buckets_failed"] != int64(1) {
			t.Fatalf("metadata = %v, want scanned=1 failed=1", got)
		}
	})

	t.Run("download failure cancels active listing", func(t *testing.T) {
		page2Started := make(chan struct{})
		var once sync.Once
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/buckets/acme/logs/tree":
				if r.URL.Query().Get("cursor") == "" {
					w.Header().Set("Link", `</api/buckets/acme/logs/tree?cursor=page2>; rel="next"`)
					_, _ = w.Write([]byte(`[{"type":"file","path":"a.txt","size":12}]`))
					return
				}
				once.Do(func() { close(page2Started) })
				<-r.Context().Done()
			case "/buckets/acme/logs/resolve/a.txt":
				select {
				case <-page2Started:
				case <-r.Context().Done():
					return
				}
				w.WriteHeader(http.StatusBadRequest)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		ctx, collect := sources.WithMetadata(t.Context())
		s := &Source{
			URL:       srv.URL,
			baseURL:   mustParseURL(t, srv.URL),
			resources: resourceSet{ResourceTypeBuckets: true},
		}
		if err := s.ensureClient(); err != nil {
			t.Fatalf("ensureClient: %v", err)
		}
		err := s.scanBucket(ctx, huggingFaceBucket{Owner: "acme", Name: "logs"}, noop)
		if err == nil {
			t.Fatal("expected bucket download error")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected joined error to include context.Canceled from canceled listing, got: %v", err)
		}
		got := collect()
		if got["huggingface.buckets_scanned"] != int64(1) || got["huggingface.buckets_failed"] != int64(1) {
			t.Fatalf("metadata = %v, want scanned=1 failed=1", got)
		}
	})
}

func TestHuggingFaceBucketObjectAndAPIURL_NoDoubleEncoding(t *testing.T) {
	src := &Source{baseURL: mustParseURL(t, "https://huggingface.co/")}
	bucket := huggingFaceBucket{Owner: "acme", Name: "my logs"}

	gotObj := src.bucketObjectURL(bucket, "sub dir/file #1%2.txt")
	wantObj := "https://huggingface.co/buckets/acme/my%20logs/resolve/sub%20dir/file%20%231%252.txt"
	if gotObj != wantObj {
		t.Fatalf("bucketObjectURL() = %q, want %q", gotObj, wantObj)
	}

	// End-to-end check against httptest server for both bucket tree API and object download.
	const wantTreePath = "/api/buckets/acme/my logs/tree"
	const wantObjPath = "/buckets/acme/my logs/resolve/my dir/secret #1.txt"
	var gotTreePath, gotObjPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case wantTreePath:
			gotTreePath = r.URL.Path
			_, _ = w.Write([]byte(`[{"type":"file","path":"my dir/secret #1.txt","size":12}]`))
		case wantObjPath:
			gotObjPath = r.URL.Path
			_, _ = w.Write([]byte("hello secret"))
		default:
			if strings.HasPrefix(r.URL.Path, "/api/") {
				gotTreePath = r.URL.Path
			} else {
				gotObjPath = r.URL.Path
			}
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dlSrc := &Source{
		baseURL:    mustParseURL(t, srv.URL+"/"),
		httpClient: http.DefaultClient,
	}
	var gotBody string
	err := dlSrc.scanBucket(context.Background(), bucket, func(f sources.Fragment, err error) error {
		if err != nil {
			return err
		}
		gotBody += f.Raw
		return nil
	})
	if err != nil {
		t.Fatalf("scanBucket failed (treePath=%q, objPath=%q): %v", gotTreePath, gotObjPath, err)
	}
	if gotBody != "hello secret" {
		t.Fatalf("fragment raw = %q, want %q", gotBody, "hello secret")
	}
}

func TestParseLinkNext_HandlesCommasAndRelTokens(t *testing.T) {
	cases := []struct {
		name   string
		header string
		want   string
	}{
		{
			name:   "cursor containing comma",
			header: `<https://huggingface.co/api/models?cursor=a,b>; rel="next"`,
			want:   "https://huggingface.co/api/models?cursor=a,b",
		},
		{
			name:   "prev and next with commas in query",
			header: `<https://huggingface.co/api/models?cursor=1,2>; rel="prev", <https://huggingface.co/api/models?cursor=3,4>; rel="next"`,
			want:   "https://huggingface.co/api/models?cursor=3,4",
		},
		{
			name:   "comma inside quoted param before unquoted rel",
			header: `<https://huggingface.co/api/models?cursor=5>; title="a, b"; rel=next`,
			want:   "https://huggingface.co/api/models?cursor=5",
		},
		{
			name:   "non-next rel ignored",
			header: `<https://huggingface.co/api/models?cursor=6>; rel="prev"`,
			want:   "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseLinkNext(tc.header); got != tc.want {
				t.Fatalf("parseLinkNext(%q) = %q, want %q", tc.header, got, tc.want)
			}
		})
	}
}

var _ sources.Source = (*Source)(nil)
