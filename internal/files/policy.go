package files

import (
	"errors"
	"path"
	"strings"
)

// Policy filters normalized slash-separated paths before any file operation.
type Policy struct {
	Include             []string
	Exclude             []string
	AllowSensitiveFiles bool // disables built-in excludes only; configured excludes still apply
}

var defaultExcludes = []string{
	"**/.git", "**/.git/**", ".git", ".git/**",
	"**/.env", "**/.env.*", ".env", ".env.*",
	"**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx", "**/*.keystore", "**/*.ppk", "**/*.asc", "**/*.priv", "**/*.private",
	"**/id_rsa", "**/id_dsa", "**/id_ecdsa", "**/id_ed25519",
	"**/id_rsa.*", "**/id_dsa.*", "**/id_ecdsa.*", "**/id_ed25519.*",
	"**/authorized_keys", "**/known_hosts", "**/.netrc", "**/.npmrc", "**/.pypirc",
	"**/credentials", "**/credentials.*", "**/*secret*", "**/*token*",
}

func ValidatePolicy(p Policy) error {
	for _, set := range [][]string{p.Include, p.Exclude} {
		for _, pattern := range set {
			if pattern == "" || strings.Contains(pattern, "\\") || strings.HasPrefix(pattern, "/") || strings.ContainsRune(pattern, 0) {
				return errors.New("file policy patterns must be non-empty relative slash globs")
			}
			for _, part := range strings.Split(pattern, "/") {
				if part == "" || part == "." || part == ".." || (strings.Contains(part, "**") && part != "**") {
					return errors.New("invalid file policy glob component")
				}
				if part != "**" {
					if _, err := path.Match(part, "probe"); err != nil {
						return errors.New("invalid file policy glob")
					}
				}
			}
		}
	}
	return nil
}

// globMatch applies slash-component glob rules; ** matches zero or more components.
func globMatch(pattern, name string) bool {
	p, n := strings.Split(pattern, "/"), strings.Split(name, "/")
	var match func(int, int) bool
	match = func(i, j int) bool {
		if i == len(p) {
			return j == len(n)
		}
		if p[i] == "**" {
			return match(i+1, j) || j < len(n) && match(i, j+1)
		}
		if j == len(n) {
			return false
		}
		ok, _ := path.Match(p[i], n[j])
		return ok && match(i+1, j+1)
	}
	return match(0, 0)
}

func (p Policy) ExplicitlyDenied(name string) bool {
	name = strings.Trim(name, "/")
	excludes := append([]string(nil), p.Exclude...)
	if !p.AllowSensitiveFiles {
		excludes = append(excludes, defaultExcludes...)
	}
	parts := strings.Split(name, "/")
	for i := range parts {
		candidate := strings.Join(parts[:i+1], "/")
		for _, pattern := range excludes {
			if globMatch(pattern, candidate) {
				return true
			}
		}
	}
	return false
}

func (p Policy) Denied(name string) bool {
	name = strings.Trim(name, "/")
	if name == "" || name == "." {
		return false
	}
	if p.ExplicitlyDenied(name) {
		return true
	}
	if len(p.Include) > 0 {
		for _, pattern := range p.Include {
			if globMatch(pattern, name) {
				return false
			}
			// Parent paths are traversable when they lead to an included path; they are
			// not surfaced as file entries unless they match an include themselves.
			if strings.HasPrefix(pattern, name+"/") {
				return false
			}
		}
		return true
	}
	return false
}

// Validate checks policy glob syntax.
func (p Policy) Validate() error { return ValidatePolicy(p) }
