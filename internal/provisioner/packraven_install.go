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
	// Bundled and download-on-start packs both ship loader metadata. Without
	// it, the generic runtime path could run an unrelated bundled installer.
	if _, ok := packLoaderInstallers[ev.loader]; !ok || ev.mcVersion == "" || ev.loaderVersion == "" {
		return nil, fmt.Errorf("Packraven archive has no supported pinned runtime: %w", errNoLaunchTarget)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	excludes := p.packRuleExcludes(server, cfg, opts)
	p.progress(server, "pack uses the Packraven layout, preparing bundled files...")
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
			rel == "server.properties" || rel == "user_jvm_args.txt" || rel == "packraven/installed.txt" || rel == ".packraven-installed.txt" || strings.HasPrefix(rel, ".packraven-stage-")
	}
	// Stage bundled files and downloads together. A failed ZIP extraction or
	// download must not replace live configurations or mods.
	stage, err := os.MkdirTemp(server.DataPath, ".packraven-stage-")
	if err != nil {
		return nil, err
	}
	keepStage := false
	defer func() {
		if !keepStage {
			os.RemoveAll(stage)
		}
	}()
	stageRel := filepath.Base(stage)
	bundle := filepath.Join(stage, "bundle")
	bundled := newPackFileSet(bundle)
	if err := p.extractZipFiltered(reader, manifest.Prefix, bundle, false, excludes, skip, bundled); err != nil {
		return nil, fmt.Errorf("extract Packraven archive: %w", err)
	}
	bundleRecord, moves, err := preparePackravenBundle(ctx, server.DataPath, stageRel, bundled.list(), opts)
	if err != nil {
		return nil, err
	}
	record, downloads, err := p.preparePackravenFiles(ctx, server, manifest.Files, excludes, opts.files, stageRel)
	if err != nil {
		return nil, err
	}
	for rel, fingerprint := range bundleRecord {
		record[rel] = fingerprint
	}
	if len(record) > maxPackravenManifestFiles {
		return nil, fmt.Errorf("Packraven file record exceeds file count limit")
	}
	moves = append(moves, downloads...)
	keepStage, err = publishPackravenMoves(ctx, server.DataPath, stageRel, moves)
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
	result.Packraven = true
	result.packravenFiles = record
	return result, nil
}

// Manage bundled mods and datapacks by their actual archive bytes, just like
// remote entries. Config and other overrides retain the existing force policy.
func preparePackravenBundle(ctx context.Context, dataPath, stageRel string, paths []string, opts packInstallOpts) (packravenRecord, []packravenMove, error) {
	root, err := os.OpenRoot(dataPath)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	record := make(packravenRecord)
	var moves []packravenMove
	for _, rel := range paths {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		opts.files.claim(filepath.Join(dataPath, filepath.FromSlash(rel)))
		move := packravenMove{source: path.Join(stageRel, "bundle", rel), target: rel, skipExisting: !opts.force}
		if validPackravenPath(rel) && !strings.HasSuffix(rel, ".disabled") {
			fingerprint, err := fingerprintPackravenFile(root, move.source)
			if err != nil {
				return nil, nil, err
			}
			record[rel] = fingerprint
			off, err := packravenDisabled(root, rel)
			if err != nil {
				return nil, nil, err
			}
			if off {
				fingerprint.VerifyOnEnable = true
				record[rel] = fingerprint
				continue
			}
			match, err := packravenFileMatches(root, rel, fingerprint)
			if err != nil {
				return nil, nil, err
			}
			if match {
				continue
			}
			move.managed, move.skipExisting = true, false
		}
		moves = append(moves, move)
	}
	return record, moves, nil
}

func fingerprintPackravenFile(root *os.Root, rel string) (packravenFingerprint, error) {
	info, err := packravenFileInfo(root, rel)
	if err != nil {
		return packravenFingerprint{}, err
	}
	if info == nil {
		return packravenFingerprint{}, fmt.Errorf("missing staged Packraven file %q", rel)
	}
	f, err := root.Open(rel)
	if err != nil {
		return packravenFingerprint{}, err
	}
	defer f.Close()
	h := newHasher("sha1")
	n, err := io.Copy(h, io.LimitReader(f, info.Size()+1))
	if err != nil {
		return packravenFingerprint{}, err
	}
	if n != info.Size() {
		return packravenFingerprint{}, fmt.Errorf("staged Packraven file %q changed size", rel)
	}
	return packravenFingerprint{SHA1: hex.EncodeToString(h.Sum(nil)), Size: n}, nil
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
	stage, err := os.MkdirTemp(server.DataPath, ".packraven-stage-")
	if err != nil {
		return nil, err
	}
	keepStage := false
	defer func() {
		if !keepStage {
			os.RemoveAll(stage)
		}
	}()
	stageRel := filepath.Base(stage)
	record, moves, err := p.preparePackravenFiles(ctx, server, files, excludes, claimed, stageRel)
	if err != nil {
		return nil, err
	}
	keepStage, err = publishPackravenMoves(ctx, server.DataPath, stageRel, moves)
	if err != nil {
		return nil, err
	}
	return record, nil
}

// Prepare verified downloads without touching the live target files.
func (p *Provisioner) preparePackravenFiles(ctx context.Context, server *v1.Server, files []packravenFile, excludes []string, claimed *packFileSet, stageRel string) (packravenRecord, []packravenMove, error) {
	record := make(packravenRecord)
	root, err := os.OpenRoot(server.DataPath)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()

	var pending []packravenFile
	reused, disabled := 0, 0
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if minecraft.MatchesPatterns(path.Base(file.Path), excludes) {
			continue
		}
		// The parser already checked these. Revalidate the path before using it.
		if !validPackravenPath(file.Path) {
			return nil, nil, fmt.Errorf("invalid Packraven path %q", file.Path)
		}
		fingerprint := packravenFingerprint{SHA1: file.SHA1, Size: file.Size}
		off, err := packravenDisabled(root, file.Path)
		if err != nil {
			return nil, nil, err
		}
		if off {
			fingerprint.VerifyOnEnable = true
			disabled++
		} else {
			match, err := packravenFileMatches(root, file.Path, fingerprint)
			if err != nil {
				return nil, nil, err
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
		return record, nil, ctx.Err()
	}

	// Staging is private, unique, on the same filesystem as the mods. The
	// downloader's atomic writes and CAS cannot overwrite the live files.
	stage := filepath.Join(server.DataPath, stageRel, "remote")
	if err := os.MkdirAll(stage, 0700); err != nil {
		return nil, nil, err
	}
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
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	var moves []packravenMove
	for i, file := range pending {
		moves = append(moves, packravenMove{
			source: path.Join(stageRel, "remote", fmt.Sprintf("%d", i)),
			target: file.Path, managed: true,
		})
	}
	return record, moves, nil
}

// Missing or incorrectly sized remote/bundled files trigger repair even when
// the saved loader launch target still exists. Do not resurrect intentionally
// disabled or excluded files, or check arbitrary configuration/world files.
func missingPackravenFiles(dataPath string, record packravenRecord, claimed, excludes []string) (bool, error) {
	root, err := os.OpenRoot(dataPath)
	if err != nil {
		return false, err
	}
	defer root.Close()
	paths := make(map[string]bool, len(record)+len(claimed))
	for rel := range record {
		paths[rel] = true
	}
	for _, rel := range claimed {
		if validPackravenPath(rel) {
			paths[rel] = true
		}
	}
	for rel := range paths {
		if minecraft.MatchesPatterns(path.Base(rel), excludes) {
			continue
		}
		// A disabled file may be explicitly included as a bundled archive entry.
		if strings.HasSuffix(rel, ".disabled") {
			continue
		}
		off, err := packravenDisabled(root, rel)
		if err != nil {
			return false, err
		}
		if off {
			continue
		}
		info, err := packravenFileInfo(root, rel)
		if err != nil {
			return false, err
		}
		fingerprint, tracked := record[rel]
		// A legacy record may only contain remote files. Reprovision once to
		// migrate previously claimed bundled entries to verified ownership.
		if info == nil || !tracked || fingerprint.VerifyOnEnable || info.Size() != fingerprint.Size {
			return true, nil
		}
	}
	return false, nil
}
