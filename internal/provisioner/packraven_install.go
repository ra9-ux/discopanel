// Native provisioning of Packraven server packs. Never runs the pack's scripts.
package provisioner

import (
	"archive/zip"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/discohaus/discopanel/internal/netguard"
	"github.com/discohaus/discopanel/pkg/minecraft"
	v1 "github.com/discohaus/discopanel/pkg/proto/discopanel/v1"
	"github.com/discohaus/discopanel/pkg/runtimespec"
	"golang.org/x/sync/errgroup"
)

// Archive URLs are untrusted. Do not grant the shared downloader's hub
// exception or use a proxy that would bypass the resolved-address guard.
var packravenDownloadClient = &http.Client{
	Transport: netguard.NewDirectTransport(true),
	Timeout:   15 * time.Minute,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("too many Packraven download redirects")
		}
		if !validPackravenURL(req.URL.String()) {
			return errors.New("blocked Packraven download redirect")
		}
		return nil
	},
}

func (p *Provisioner) installFromPackraven(ctx context.Context, server *v1.Server, cfg *v1.ServerProperties, reader *zip.ReadCloser, manifest *packravenManifest, ev packEvidence, opts packInstallOpts) (*Result, error) {
	// Resolve the pinned runtime before writing anything. A remote pack without
	// metadata must not silently infer the latest loader from a partial mod set.
	if len(manifest.Files) > 0 {
		if _, ok := packLoaderInstallers[ev.loader]; !ok || ev.mcVersion == "" || ev.loaderVersion == "" {
			return nil, fmt.Errorf("Packraven download manifest has no supported pinned runtime: %w", errNoLaunchTarget)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	excludes := p.packRuleExcludes(server, cfg, opts)
	p.progress(server, "pack uses the Packraven layout, extracting bundled files...")
	remote := make(map[string]bool, len(manifest.Files))
	for _, file := range manifest.Files {
		remote[strings.ToLower(file.Path)] = true
	}
	// Do not import another instance's native state or Packraven's mutable
	// installation record. Remote entries must go through the verified download
	// path even if the archive happens to contain a copy.
	skip := func(rel string) bool {
		// Match the manifest's case-insensitive collision check, including on
		// filesystems where a differently cased ZIP entry aliases a live file.
		rel = strings.ToLower(path.Clean(rel))
		return remote[rel] || rel == runtimespec.StateDir || strings.HasPrefix(rel, runtimespec.StateDir+"/") ||
			rel == "packraven/installed.txt" || rel == ".packraven-installed.txt"
	}
	if err := p.extractZipFiltered(reader, manifest.Prefix, server.DataPath, !opts.force, excludes, skip, opts.files); err != nil {
		return nil, fmt.Errorf("extract Packraven archive: %w", err)
	}
	record, err := p.installPackravenFiles(ctx, server, manifest.Files, excludes, opts.files)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result, err := p.installPackRuntime(ctx, server, cfg, ev)
	if err != nil {
		return nil, err
	}
	result.packravenFiles = record
	return result, nil
}

// Regular files only, with no symlink components. os.Root also contains
// filesystem operations within the server directory, including renames.
func packravenFileInfo(root *os.Root, rel string) (fs.FileInfo, error) {
	parts := strings.Split(rel, "/")
	for i := range parts {
		info, err := root.Lstat(strings.Join(parts[:i+1], "/"))
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if i < len(parts)-1 {
			if !info.IsDir() {
				return nil, fmt.Errorf("Packraven path %q has a non-directory or linked parent", rel)
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("Packraven path %q is not a regular file", rel)
		}
		return info, nil
	}
	return nil, nil
}

func packravenFileMatches(root *os.Root, rel string, want packravenFingerprint) (bool, error) {
	info, err := packravenFileInfo(root, rel)
	if err != nil || info == nil || info.Size() != want.Size {
		return false, err
	}
	f, err := root.Open(rel)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := newHasher("sha1")
	n, err := io.Copy(h, io.LimitReader(f, want.Size+1))
	if err != nil {
		return false, err
	}
	return n == want.Size && strings.EqualFold(hex.EncodeToString(h.Sum(nil)), want.SHA1), nil
}

func packravenDisabledPaths(rel string) []string {
	// Packraven uses a .disabled suffix; DiscoPanel moves disabled mods to
	// the sibling mods_disabled directory. Preserve both conventions.
	return []string{rel + ".disabled", path.Join(path.Dir(rel)+"_disabled", path.Base(rel))}
}

func packravenDisabled(root *os.Root, rel string) (bool, error) {
	for _, candidate := range packravenDisabledPaths(rel) {
		info, err := packravenFileInfo(root, candidate)
		if err != nil {
			return false, err
		}
		if info != nil {
			return true, nil
		}
	}
	return false, nil
}

// Verify existing files even without force, queue only missing/mismatched
// ones, and stage all downloads before publishing any of them.
func (p *Provisioner) installPackravenFiles(ctx context.Context, server *v1.Server, files []packravenFile, excludes []string, claimed *packFileSet) (packravenRecord, error) {
	record := make(packravenRecord)
	root, err := os.OpenRoot(server.DataPath)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	var pending []packravenFile
	reused, disabled := 0, 0
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if minecraft.MatchesPatterns(path.Base(file.Path), excludes) {
			continue
		}
		// The parser already checked these. Revalidate the path before using it.
		if !validPackravenPath(file.Path) {
			return nil, fmt.Errorf("invalid Packraven path %q", file.Path)
		}
		fingerprint := packravenFingerprint{SHA1: file.SHA1, Size: file.Size}
		off, err := packravenDisabled(root, file.Path)
		if err != nil {
			return nil, err
		}
		if off {
			disabled++
		} else {
			match, err := packravenFileMatches(root, file.Path, fingerprint)
			if err != nil {
				return nil, err
			}
			if match {
				reused++
			} else {
				pending = append(pending, file)
			}
		}
		record[file.Path] = fingerprint
		claimed.claim(filepath.Join(server.DataPath, filepath.FromSlash(file.Path)))
	}
	p.progress(server, "Packraven: downloading %d files (%d verified, %d disabled, %d excluded)...",
		len(pending), reused, disabled, len(files)-len(record))
	if len(pending) == 0 {
		return record, ctx.Err()
	}

	// Staging is private, unique, on the same filesystem as the mods. The
	// downloader's atomic writes and CAS cannot overwrite the live files.
	stage, err := os.MkdirTemp(server.DataPath, ".packraven-stage-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	stageRel := filepath.Base(stage)
	var done atomic.Int64
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(packDownloadConcurrency)
	for i, file := range pending {
		if gctx.Err() != nil {
			break
		}
		g.Go(func() error {
			if err := gctx.Err(); err != nil {
				return err
			}
			dest := filepath.Join(stage, fmt.Sprintf("%d", i))
			sum := &checksum{algo: "sha1", value: file.SHA1}
			size := file.Size
			if err := p.downloadWithPolicy(gctx, file.URL, dest, sum, nil, nil, downloadPolicy{
				size: &size, client: packravenDownloadClient,
			}); err != nil {
				return fmt.Errorf("Packraven download %q: %w", file.Path, err)
			}
			if n := done.Add(1); n%25 == 0 || n == int64(len(pending)) {
				p.progress(server, "Packraven: downloaded %d/%d files...", n, len(pending))
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Preflight all final destinations. A failed download leaves the old mods
	// intact. Root.Rename is confined to the server and replaces atomically.
	for _, file := range pending {
		if _, err := packravenFileInfo(root, file.Path); err != nil {
			return nil, err
		}
		if err := root.MkdirAll(path.Dir(file.Path), 0755); err != nil {
			return nil, err
		}
	}
	for i, file := range pending {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		off, err := packravenDisabled(root, file.Path)
		if err != nil {
			return nil, err
		}
		if off {
			continue
		}
		if err := root.Rename(path.Join(stageRel, fmt.Sprintf("%d", i)), file.Path); err != nil {
			return nil, fmt.Errorf("install Packraven file %q: %w", file.Path, err)
		}
	}
	p.progress(server, "Packraven downloads complete (%d files)", len(pending))
	return record, nil
}
