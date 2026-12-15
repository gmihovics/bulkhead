// Package image converts OCI images into bootable ext4 root filesystems.
//
// The image is flattened and written with `mkfs.ext4 -d <tarball>`, which
// needs e2fsprogs >= 1.47.1 (or Docker to run one). No root privileges or
// loop devices are required. The guest agent is not part of the image; the
// daemon supplies it in an initramfs at boot.
package image

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/gmihovics/bulkhead/internal/store"
)

// CredentialsLabel lists, comma-separated, the credentials an image needs,
// e.g. LABEL dev.bulkhead.credentials="anthropic".
const CredentialsLabel = "dev.bulkhead.credentials"

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// dockerPrefix selects an image from the local Docker engine instead of a registry.
const dockerPrefix = "docker://"

type BuildOptions struct {
	Name    string // local image name
	Ref     string // registry reference, or docker://<image> for a local Docker image
	SizeGiB int    // sparse filesystem size
	Arch    string // GOARCH of the guest; defaults to the host's
	Log     io.Writer
}

func Build(ctx context.Context, s *store.Store, opts BuildOptions) (store.Image, error) {
	if err := store.ValidName(opts.Name); err != nil {
		return store.Image{}, err
	}
	if opts.Arch == "" {
		opts.Arch = runtime.GOARCH
	}
	if opts.SizeGiB == 0 {
		opts.SizeGiB = 16
	}
	if opts.Log == nil {
		opts.Log = io.Discard
	}
	mkfs, _ := findMkfs() // empty: fall back to a container

	work, err := os.MkdirTemp(s.Root, "build-")
	if err != nil {
		return store.Image{}, err
	}
	defer os.RemoveAll(work)

	fmt.Fprintf(opts.Log, "resolving %s (linux/%s)\n", opts.Ref, opts.Arch)
	img, err := fetch(ctx, opts.Ref, opts.Arch, work)
	if err != nil {
		return store.Image{}, err
	}
	digest, err := img.Digest()
	if err != nil {
		return store.Image{}, err
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return store.Image{}, err
	}
	if cfg.Architecture != "" && cfg.Architecture != opts.Arch {
		return store.Image{}, fmt.Errorf("image architecture is %s, guest needs %s", cfg.Architecture, opts.Arch)
	}

	fmt.Fprintf(opts.Log, "flattening %s\n", digest)
	tarPath := filepath.Join(work, "rootfs.tar")
	if err := writeRootfsTar(img, tarPath); err != nil {
		return store.Image{}, err
	}

	fmt.Fprintf(opts.Log, "writing ext4 filesystem (%d GiB sparse)\n", opts.SizeGiB)
	ext4 := filepath.Join(work, "rootfs.ext4")
	if err := makeExt4(ctx, mkfs, work, opts.SizeGiB, opts.Log); err != nil {
		return store.Image{}, err
	}

	meta := store.Image{
		Name:        opts.Name,
		Ref:         opts.Ref,
		Digest:      digest.String(),
		Env:         cfg.Config.Env,
		Command:     append(append([]string{}, cfg.Config.Entrypoint...), cfg.Config.Cmd...),
		WorkDir:     cfg.Config.WorkingDir,
		User:        cfg.Config.User,
		Credentials: splitList(cfg.Config.Labels[CredentialsLabel]),
		CreatedAt:   time.Now().UTC(),
	}
	dir := s.ImageDir(opts.Name)
	if err := os.RemoveAll(dir); err != nil {
		return store.Image{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return store.Image{}, err
	}
	if err := os.Rename(ext4, meta.RootfsPath(s)); err != nil {
		return store.Image{}, err
	}
	return meta, s.SaveImage(meta)
}

func fetch(ctx context.Context, ref, arch, work string) (v1.Image, error) {
	if local, ok := strings.CutPrefix(ref, dockerPrefix); ok {
		// `docker save` keeps us free of the Docker client library.
		out := filepath.Join(work, "image.tar")
		cmd := exec.CommandContext(ctx, "docker", "save", "--platform", "linux/"+arch, "-o", out, local)
		if b, err := cmd.CombinedOutput(); err != nil {
			// Older engines lack --platform; retry without it.
			cmd = exec.CommandContext(ctx, "docker", "save", "-o", out, local)
			if b2, err2 := cmd.CombinedOutput(); err2 != nil {
				return nil, fmt.Errorf("docker save %s: %w\n%s%s", local, err2, b, b2)
			}
		}
		return tarball.ImageFromPath(out, nil)
	}
	r, err := name.ParseReference(ref)
	if err != nil {
		return nil, err
	}
	return remote.Image(r,
		remote.WithContext(ctx),
		remote.WithAuthFromKeychain(authn.DefaultKeychain),
		remote.WithPlatform(v1.Platform{OS: "linux", Architecture: arch}),
	)
}

// requiredDirs must exist for the agent's early mounts.
var requiredDirs = []string{"dev", "proc", "sys", "run", "tmp", "etc", "root"}

func writeRootfsTar(img v1.Image, out string) error {
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()
	tw := tar.NewWriter(f)

	rc := mutate.Extract(img)
	defer rc.Close()
	tr := tar.NewReader(rc)
	seen := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read image layers: %w", err)
		}
		clean := path.Clean(strings.TrimPrefix(hdr.Name, "/"))
		if clean == "." {
			continue
		}
		hdr.Name = clean
		if hdr.Typeflag == tar.TypeDir {
			hdr.Name += "/"
		}
		seen[clean] = true
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := io.Copy(tw, tr); err != nil {
			return err
		}
	}

	now := time.Now()
	for _, d := range requiredDirs {
		if seen[d] {
			continue
		}
		mode := int64(0o755)
		if d == "tmp" {
			mode = 0o1777
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: d + "/", Mode: mode, ModTime: now}); err != nil {
			return err
		}
	}

	if err := tw.Close(); err != nil {
		return err
	}
	return f.Close()
}

// mkfsContainerImage provides an e2fsprogs built with libarchive when the
// host's lacks it (Homebrew builds without it).
const mkfsContainerImage = "debian:trixie-slim"

// libarchive rejects non-ASCII paths (common in npm packages) under the C locale.
const utf8Locale = "LC_ALL=C.UTF-8"

// makeExt4 turns work/rootfs.tar into work/rootfs.ext4. mkfs may be empty
// when no native mkfs.ext4 is installed.
func makeExt4(ctx context.Context, mkfs, work string, sizeGiB int, log io.Writer) error {
	args := []string{"-q", "-F", "-L", "bulkhead-root", "-d", "rootfs.tar", "rootfs.ext4", fmt.Sprintf("%dG", sizeGiB)}
	if mkfs != "" {
		cmd := exec.CommandContext(ctx, mkfs, args...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(), utf8Locale)
		out, err := cmd.CombinedOutput()
		if err == nil {
			return nil
		}
		if !strings.Contains(string(out), "libarchive") {
			return fmt.Errorf("mkfs.ext4: %w\n%s", err, out)
		}
		fmt.Fprintln(log, "native mkfs.ext4 lacks tarball support; using a Linux container")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return errors.New("need e2fsprogs >= 1.47.1 built with libarchive, or Docker to run one")
	}
	script := "apt-get update -qq >/dev/null && apt-get install -y -qq e2fsprogs libarchive13t64 >/dev/null 2>&1 && mkfs.ext4 \"$@\""
	cmd := exec.CommandContext(ctx, "docker", append([]string{
		"run", "--rm", "-v", work + ":/work", "-w", "/work", "-e", utf8Locale, mkfsContainerImage,
		"sh", "-c", script, "mkfs",
	}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("containerized mkfs.ext4: %w\n%s", err, out)
	}
	return nil
}

func findMkfs() (string, error) {
	if p, err := exec.LookPath("mkfs.ext4"); err == nil {
		return p, nil
	}
	for _, p := range []string{
		"/opt/homebrew/opt/e2fsprogs/sbin/mkfs.ext4",
		"/usr/local/opt/e2fsprogs/sbin/mkfs.ext4",
		"/sbin/mkfs.ext4",
		"/usr/sbin/mkfs.ext4",
	} {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", errors.New("mkfs.ext4 not found: install e2fsprogs >= 1.47.1 (macOS: brew install e2fsprogs)")
}

// CloneFile copies src to dst using a copy-on-write clone where the
// filesystem supports it (APFS, XFS, btrfs), falling back to a sparse copy.
func CloneFile(ctx context.Context, src, dst string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "cp", "-c", src, dst)
	default:
		cmd = exec.CommandContext(ctx, "cp", "--reflink=auto", "--sparse=always", src, dst)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("clone %s: %w\n%s", src, err, out)
	}
	return nil
}
