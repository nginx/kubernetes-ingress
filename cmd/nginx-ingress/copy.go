package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// nginxConfigDir is the directory that -copy-nginx-config-to copies.
const nginxConfigDir = "/etc/nginx"

// copyDir copies the contents of src into dst, as `cp -dR src/. dst` does: directories are created, symbolic links are
// recreated as links, and regular files are copied with their permission bits, less the umask. A file or link that
// already exists in dst is replaced, never written through. Each copied path is written to out.
func copyDir(src, dst string, out io.Writer) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch mode := info.Mode(); {
		case mode.IsDir():
			err = os.MkdirAll(target, mode.Perm())
		case mode&fs.ModeSymlink != 0:
			err = copySymlink(path, target)
		case mode.IsRegular():
			err = copyFile(path, target, mode.Perm())
		default:
			err = fmt.Errorf("unsupported file type %v", mode.Type())
		}
		if err != nil {
			return fmt.Errorf("copying %q: %w", path, err)
		}
		_, err = fmt.Fprintf(out, "%q -> %q\n", path, target)
		return err
	})
}

func copySymlink(src, dst string) error {
	link, err := os.Readlink(src)
	if err != nil {
		return err
	}
	if err := removeIfExists(dst); err != nil {
		return err
	}
	return os.Symlink(link, dst)
}

func copyFile(src, dst string, perm fs.FileMode) error {
	// #nosec G304 -- src is a file that copyDir found under nginxConfigDir, which is in the image
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	if err := removeIfExists(dst); err != nil {
		return err
	}
	// #nosec G304 -- dst is under the directory the pod spec passes to -copy-nginx-config-to
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		return errors.Join(err, out.Close())
	}
	return out.Close()
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
