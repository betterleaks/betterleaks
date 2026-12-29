package gogit

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/betterleaks/betterleaks/v2/internal/gitobj"
	"github.com/go-git/gcfg/v2"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	format "github.com/go-git/go-git/v5/plumbing/format/config"
)

// projectRepositoryConfig projects read-only repo settings onto go-git's config
// types without using go-git's O(N^2) general decoder, and preserves validation
// of pack.window, protocol.version, branch/refspec, and url.*.insteadOf rules.
func projectRepositoryConfig(decoded *format.Config) (*config.Config, error) {
	c := config.NewConfig()
	c.Raw = decoded
	if window := decoded.Section("pack").Option("window"); window != "" {
		if _, err := strconv.ParseUint(window, 10, 32); err != nil {
			return nil, err
		}
	}
	if version := decoded.Section("protocol").Option("version"); version != "" && version != "0" && version != "1" && version != "2" {
		return nil, fmt.Errorf("unsupported Git protocol version %q", version)
	}
	for _, branch := range decoded.Section("branch").Subsections {
		b := &config.Branch{
			Name: branch.Name, Remote: branch.Options.Get("remote"),
			Merge:       plumbing.ReferenceName(branch.Options.Get("merge")),
			Rebase:      branch.Options.Get("rebase"),
			Description: strings.ReplaceAll(branch.Options.Get("description"), `\n`, "\n"),
		}
		if err := gitobj.ValidateReferenceName(plumbing.NewBranchReferenceName(b.Name)); err != nil {
			return nil, err
		}
		validation := *b
		validation.Name, validation.Merge = "branch", ""
		if err := validation.Validate(); err != nil {
			return nil, err
		}
		c.Branches[b.Name] = b
	}
	for _, remote := range decoded.Section("remote").Subsections {
		r := &config.RemoteConfig{
			Name:   remote.Name,
			URLs:   append(remote.Options.GetAll("url"), remote.Options.GetAll("pushurl")...),
			Mirror: remote.Options.Get("mirror") == "true",
			Fetch:  nil,
		}
		for _, value := range remote.Options.GetAll("fetch") {
			spec := config.RefSpec(value)
			if err := spec.Validate(); err != nil {
				return nil, err
			}
			r.Fetch = append(r.Fetch, spec)
		}
		c.Remotes[r.Name] = r
	}
	applyRepositoryURLRules(c)
	return c, nil
}

// mergeWorktreeConfig overrides individual shared keys in remote/branch/url
// sections before URL rewrite rules are applied; format/extension settings stay shared.
func mergeWorktreeConfig(shared, worktree *format.Config) {
	mergeOptions := func(base, overlay format.Options) format.Options {
		keys := make(map[string]bool, len(overlay))
		for _, opt := range overlay {
			keys[strings.ToLower(opt.Key)] = true
		}
		return append(slices.DeleteFunc(base, func(opt *format.Option) bool { return keys[strings.ToLower(opt.Key)] }), overlay...)
	}
	for _, name := range []string{"remote", "branch", "url"} {
		if !worktree.HasSection(name) {
			continue
		}
		base, overlay := shared.Section(name), worktree.Section(name)
		base.Options = mergeOptions(base.Options, overlay.Options)
		byName := make(map[string]*format.Subsection, len(base.Subsections))
		for _, sub := range base.Subsections {
			byName[sub.Name] = sub
		}
		for _, sub := range overlay.Subsections {
			if existing := byName[sub.Name]; existing != nil {
				existing.Options = mergeOptions(existing.Options, sub.Options)
			} else {
				base.Subsections = append(base.Subsections, sub)
				byName[sub.Name] = sub
			}
		}
	}
}

// decodeRepositoryConfig indexes sections and subsections in O(N) via gcfg so
// repositories with thousands of branches do not suffer quadratic lookup cost.
func decodeRepositoryConfig(raw string) (*format.Config, error) {
	c := format.New()
	sections := make(map[string]*format.Section)
	subsections := make(map[*format.Section]map[string]*format.Subsection)
	var lastName, lastSub string
	var section *format.Section
	var subsection *format.Subsection
	err := gcfg.ReadWithCallback(strings.NewReader(raw), func(name, sub, key, value string, _ bool) error {
		if section == nil || name != lastName || sub != lastSub {
			folded := strings.ToLower(name)
			if section = sections[folded]; section == nil {
				section = &format.Section{Name: name, Options: nil, Subsections: nil}
				sections[folded] = section
				c.Sections = append(c.Sections, section)
			}
			subsection = nil
			if sub != "" {
				byName := subsections[section]
				if byName == nil {
					byName = make(map[string]*format.Subsection)
					subsections[section] = byName
				}
				if subsection = byName[sub]; subsection == nil {
					subsection = &format.Subsection{Name: sub, Options: nil}
					byName[sub] = subsection
					section.Subsections = append(section.Subsections, subsection)
				}
			}
			lastName, lastSub = name, sub
		}
		if key != "" {
			option := &format.Option{Key: key, Value: value}
			if subsection != nil {
				subsection.Options = append(subsection.Options, option)
			} else {
				section.Options = append(section.Options, option)
			}
		}
		return nil
	})
	return c, err
}

func parseConfigBool(value string) (bool, error) {
	switch strings.ToLower(value) {
	case "true", "yes", "on":
		return true, nil
	case "false", "no", "off":
		return false, nil
	}
	n, err := strconv.Atoi(value)
	return n != 0, err
}

// applyRepositoryURLRules applies Git's multiple-value, longest-match,
// first-tie url.*.insteadOf rewrite semantics (ignoring pushInsteadOf).
func applyRepositoryURLRules(c *config.Config) {
	if !c.Raw.HasSection("url") {
		return
	}
	rules := c.Raw.Section("url").Subsections
	for _, remote := range c.Remotes {
		for n, original := range remote.URLs {
			longest := 0
			for _, rule := range rules {
				for _, prefix := range rule.Options.GetAll("insteadOf") {
					if len(prefix) > longest && strings.HasPrefix(original, prefix) {
						longest = len(prefix)
						remote.URLs[n] = rule.Name + original[longest:]
					}
				}
			}
		}
	}
}

// checkRawExtensions rejects unknown repository extensions and unsupported
// format versions so a future format is never misinterpreted silently.
func checkRawExtensions(raw *format.Config) error {
	version := raw.Section("core").Option("repositoryformatversion")
	if version == "" {
		version = "0"
	}
	number, err := strconv.ParseUint(version, 10, 32)
	if err != nil || number > 1 {
		return fmt.Errorf("unsupported Git repository format version %q", version)
	}
	for _, option := range raw.Section("extensions").Options {
		name, value := strings.ToLower(option.Key), strings.ToLower(option.Value)
		switch name {
		case "noop", "partialclone":
			continue
		case "worktreeconfig", "preciousobjects":
			if _, err := parseConfigBool(value); err == nil {
				continue
			}
		case "noop-v1", "objectformat", "relativeworktrees", "refstorage":
			if number != 1 {
				return fmt.Errorf("core.repositoryformatversion does not support extension: %s", name)
			}
			if name == "noop-v1" || name == "objectformat" && (value == "" || value == "sha1" || value == "sha256") || name == "relativeworktrees" && (value == "true" || value == "false") || name == "refstorage" && (value == "files" || value == "reftable") {
				continue
			}
		}
		return fmt.Errorf("unknown extension: %s", name)
	}
	return nil
}

func hasPartialCloneConfig(c *config.Config) bool {
	if c == nil || c.Raw == nil {
		return false
	}
	if c.Raw.Section("extensions").Option("partialclone") != "" {
		return true
	}
	for _, remote := range c.Raw.Section("remote").Subsections {
		if ok, err := parseConfigBool(remote.Options.Get("promisor")); err == nil && ok {
			return true
		}
	}
	return false
}
