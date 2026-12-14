package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeTestFile(t *testing.T, path, content string, perm fs.FileMode) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), perm))
	require.NoError(t, os.Chmod(path, perm))
}

// assertCopied checks that dst is a regular file with content and the owner bits of perm, and no bits perm doesn't have.
// Group and other bits can be fewer than perm's, because the umask applies.
func assertCopied(t *testing.T, dst, content string, perm fs.FileMode) {
	t.Helper()
	info, err := os.Lstat(dst)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular(), "%s is not a regular file", dst)
	assert.Equal(t, perm&0o700, info.Mode().Perm()&0o700, "owner bits of %s", dst)
	assert.Zero(t, info.Mode().Perm()&^perm, "%s has bits its source doesn't have", dst)
	// #nosec G304 -- dst is a file the test copied into its temporary directory
	got, err := os.ReadFile(dst)
	require.NoError(t, err)
	assert.Equal(t, content, string(got))
}

func assertSymlink(t *testing.T, path, target string) {
	t.Helper()
	got, err := os.Readlink(path)
	require.NoError(t, err)
	assert.Equal(t, target, got)
}

func TestCopyDirCopiesFilesDirectoriesAndLinks(t *testing.T) {
	t.Parallel()
	src, dst := t.TempDir(), t.TempDir()
	writeTestFile(t, filepath.Join(src, "nginx.conf"), "worker_processes auto;\n", 0o640)
	require.NoError(t, os.Mkdir(filepath.Join(src, "conf.d"), 0o750))
	writeTestFile(t, filepath.Join(src, "conf.d", "default.conf"), "server {}\n", 0o600)
	require.NoError(t, os.Symlink("/usr/lib/nginx/modules", filepath.Join(src, "modules")))
	require.NoError(t, os.Symlink("conf.d/default.conf", filepath.Join(src, "default.conf")))

	var out bytes.Buffer
	require.NoError(t, copyDir(src, dst, &out))

	assertCopied(t, filepath.Join(dst, "nginx.conf"), "worker_processes auto;\n", 0o640)
	assertCopied(t, filepath.Join(dst, "conf.d", "default.conf"), "server {}\n", 0o600)
	info, err := os.Stat(filepath.Join(dst, "conf.d"))
	require.NoError(t, err)
	assert.True(t, info.IsDir())
	assertSymlink(t, filepath.Join(dst, "modules"), "/usr/lib/nginx/modules")
	assertSymlink(t, filepath.Join(dst, "default.conf"), "conf.d/default.conf")
	assert.Contains(t, out.String(), `"`+filepath.Join(src, "nginx.conf")+`" -> "`+filepath.Join(dst, "nginx.conf")+`"`)
}

func TestCopyDirReplacesExistingEntries(t *testing.T) {
	t.Parallel()
	src, dst, outside := t.TempDir(), t.TempDir(), t.TempDir()
	writeTestFile(t, filepath.Join(src, "nginx.conf"), "new\n", 0o644)
	require.NoError(t, os.Symlink("/usr/lib/nginx/modules", filepath.Join(src, "modules")))

	// The copy must replace a link in dst, not write through it.
	victim := filepath.Join(outside, "victim")
	writeTestFile(t, victim, "unchanged\n", 0o644)
	require.NoError(t, os.Symlink(victim, filepath.Join(dst, "nginx.conf")))
	writeTestFile(t, filepath.Join(dst, "modules"), "old\n", 0o644)

	require.NoError(t, copyDir(src, dst, &bytes.Buffer{}))

	assertCopied(t, filepath.Join(dst, "nginx.conf"), "new\n", 0o644)
	assertCopied(t, victim, "unchanged\n", 0o644)
	assertSymlink(t, filepath.Join(dst, "modules"), "/usr/lib/nginx/modules")
}

func TestCopyDirFailsWithoutSource(t *testing.T) {
	t.Parallel()
	err := copyDir(filepath.Join(t.TempDir(), "missing"), t.TempDir(), &bytes.Buffer{})
	assert.ErrorIs(t, err, fs.ErrNotExist)
}
