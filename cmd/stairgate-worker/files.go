package main

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
)

// writeFiles places files below home before the agent exists, mode 0600 in
// directories of mode 0700.
func writeFiles(home string, files map[string]string) error {
	if len(files) == 0 {
		return nil
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer root.Close()
	for name, content := range files {
		if name == "." || path.Clean(name) != name || !filepath.IsLocal(name) {
			return fmt.Errorf("unsafe file path %.100q", name)
		}
		if d := path.Dir(name); d != "." {
			if err := root.MkdirAll(d, 0o700); err != nil {
				return err
			}
		}
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = f.WriteString(content)
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	return nil
}
