package provisioner

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/discohaus/discopanel/internal/metrics"
	"github.com/discohaus/discopanel/pkg/files"
	"github.com/discohaus/discopanel/pkg/minecraft"
	v1 "github.com/discohaus/discopanel/pkg/proto/discopanel/v1"
	"github.com/discohaus/discopanel/pkg/runtimespec"
	"golang.org/x/sync/errgroup"
)

func validPackravenDigest(sum string) bool {
	raw, err := hex.DecodeString(sum)
	return err == nil && len(raw) == sha256.Size
}

// Only remove stale originals still matching the previous pack. Never sweep disabled copies.
func (p *Provisioner) sweepPackraven(ctx context.Context, server *v1.Server, previous *v1.Manifest, result *Result, cfg *v1.ServerProperties) {
	root, err := os.OpenRoot(server.DataPath)
	if err != nil {
		return
	}
	defer root.Close()
	protected := protectedPackPrefixes(server.DataPath)
	for _, rel := range previous.PackFiles {
		if !safePackravenPath(rel) || packravenProtected(rel, protected) || result.Packraven.GetFiles()[rel] != "" {
			continue
		}
		if cfg.GetPackravenEditorMode() && strings.HasPrefix(rel, "mods/") {
			continue
		}
		sum := previous.Packraven.Files[rel]
		info, err := packravenFileInfo(root, rel)
		if err == nil && info != nil && verifyChecksum(filepath.Join(server.DataPath, rel), &checksum{algo: "sha1", value: sum}) {
			if err := root.Remove(rel); err == nil {
				p.action(ctx, server, "provisioner", v1.ServerActionKind_SERVER_ACTION_KIND_PROVISION_SWEEP, metrics.Attrs{"file": rel}, "removed stale pack file %s", rel)
			}
		}
	}
}

func packravenArchive(sum string) string {
	return path.Join(runtimespec.StateDir, "installers", "packraven-"+sum+".zip")
}

// Keep the original archive available for repair even when the provider changes.
func (p *Provisioner) installPackraven(ctx context.Context, server *v1.Server, cfg *v1.ServerProperties, reader *zip.ReadCloser, archive string, pack *packravenManifest, opts packInstallOpts) (*Result, error) {
	state, err := packravenAdvice(&reader.Reader, pack.Prefix)
	if err != nil {
		return nil, err
	}
	source, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(source, files.MaxExtractBytes+1))
	if err != nil {
		return nil, err
	}
	if size > files.MaxExtractBytes {
		return nil, fmt.Errorf("oversized Packraven archive")
	}
	state.ArchiveSha256 = hex.EncodeToString(hash.Sum(nil))
	previous := opts.previous.GetPackraven()
	if opts.repair && state.ArchiveSha256 != previous.GetArchiveSha256() {
		return nil, fmt.Errorf("installed Packraven archive failed verification")
	}
	backup := cfg.PackravenBackupUpdate == nil || cfg.GetPackravenBackupUpdate()
	if !opts.repair && backup && packravenVersionChanged(opts, state.ArchiveSha256) {
		if err := p.backupPackraven(ctx, server); err != nil {
			return nil, fmt.Errorf("Packraven update backup failed: %w", err)
		}
	}
	root, err := os.OpenRoot(server.DataPath)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	cache := packravenArchive(state.ArchiveSha256)
	if _, err := packravenFileInfo(root, cache); err != nil {
		return nil, err
	}
	if !opts.repair {
		dst := filepath.Join(server.DataPath, cache)
		if err := cloneOrCopy(archive, dst); err != nil {
			return nil, err
		}
		if !verifyChecksum(dst, &checksum{algo: "sha256", value: state.ArchiveSha256}) {
			_ = root.Remove(cache)
			return nil, fmt.Errorf("Packraven archive changed during provisioning")
		}
	}
	p.progress(server, "installing Packraven server pack (%s, Minecraft %s)...", pack.evidence.loaderID, pack.evidence.mcVersion)
	if err := p.applyPackravenFiles(ctx, server, cfg, reader, pack, root, state, opts); err != nil {
		if !opts.repair && previous.GetArchiveSha256() != state.ArchiveSha256 {
			_ = root.Remove(cache)
		}
		return nil, err
	}
	if opts.repair {
		return &Result{Packraven: state}, nil
	}
	result, err := p.installPackRuntime(ctx, server, cfg, pack.evidence)
	if err != nil {
		if previous.GetArchiveSha256() != state.ArchiveSha256 {
			_ = root.Remove(cache)
		}
		return nil, err
	}
	result.Packraven = state
	return result, nil
}

func packravenVersionChanged(opts packInstallOpts, sum string) bool {
	installed := opts.previous.GetModpack()
	if installed == nil || opts.desired == nil {
		return false
	}
	if installed.Source != opts.desired.source || installed.Id != opts.desired.id {
		return true
	}
	if opts.desired.versionID != "" {
		return installed.VersionId != opts.desired.versionID
	}
	return opts.previous.GetPackraven() != nil && opts.previous.Packraven.ArchiveSha256 != sum
}

func (p *Provisioner) backupPackraven(ctx context.Context, server *v1.Server) error {
	if p.cfg == nil || p.cfg.Storage.BackupDir == "" {
		return fmt.Errorf("backup directory is not configured")
	}
	dir := filepath.Join(p.cfg.Storage.BackupDir, filepath.Base(server.DataPath))
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	name := "pre-modpack-update_" + time.Now().UTC().Format("20060102-150405.000000000") + ".zip"
	dest := filepath.Join(dir, name)
	count, err := files.CreateZipArchive([]string{"."}, server.DataPath, dest, true)
	if err != nil {
		_ = os.Remove(dest)
		return err
	}
	p.action(ctx, server, "provisioner", v1.ServerActionKind_SERVER_ACTION_KIND_BACKUP_CREATE, metrics.Attrs{"file": name}, "created %s before modpack update (%d files)", name, count)
	return nil
}

// Check every component, including symlinks that point inside the server.
func packravenFileInfo(root *os.Root, rel string) (fs.FileInfo, error) {
	parts := strings.Split(rel, "/")
	var info fs.FileInfo
	for i := range parts {
		var err error
		info, err = root.Lstat(strings.Join(parts[:i+1], "/"))
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if (i < len(parts)-1 && !info.IsDir()) || (i == len(parts)-1 && !info.Mode().IsRegular()) {
			return nil, fmt.Errorf("unsafe Packraven target %q", rel)
		}
	}
	return info, nil
}

func packravenProtected(rel string, prefixes []string) bool {
	rel = strings.ToLower(rel)
	if protectedPackPath(rel, prefixes) || packravenInstallerFamily(rel) != "" {
		return true
	}
	first, _, _ := strings.Cut(rel, "/")
	switch first {
	case "packraven", "world", "world_nether", "world_the_end", "libraries", "versions", "mods_disabled", "logs", "crash-reports", "backups", "java", ".discopanel":
		return true
	}
	switch rel {
	case "permissions.json", "permissions.yml", "permissions.yaml", "permissions.toml",
		"ops.txt", "white-list.txt", "whitelist.txt", "banned-players.txt", "banned-ips.txt",
		"user_jvm_args.txt", "java.txt", packravenLegacyDownloadList, "packraven-downloader.jar",
		".packraven-installed.txt", "fabric-server-launch.properties", "bukkit.yml", "spigot.yml":
		return true
	}
	switch path.Ext(rel) {
	case ".sh", ".bat", ".cmd", ".ps1", ".exe", ".dll", ".so", ".dylib":
		return true
	case ".jar":
		return !strings.HasPrefix(rel, "mods/")
	}
	return strings.HasPrefix(first, ".") || path.Base(rel) == "level.dat"
}

func (p *Provisioner) applyPackravenFiles(ctx context.Context, server *v1.Server, cfg *v1.ServerProperties, reader *zip.ReadCloser, pack *packravenManifest, root *os.Root, state *v1.PackravenState, opts packInstallOpts) error {
	stage, err := os.MkdirTemp(filepath.Join(server.DataPath, runtimespec.StateDir), ".packraven-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	stageRel := path.Join(runtimespec.StateDir, filepath.Base(stage))
	prefixes := protectedPackPrefixes(server.DataPath)
	for i := range prefixes {
		prefixes[i] = strings.ToLower(prefixes[i])
	}
	if level := cfg.GetLevel(); level != "" {
		prefixes = append(prefixes, strings.ToLower(level)+"/")
	}
	excludes := p.packRuleExcludes(server, cfg, opts)
	var choices map[string]bool
	// Explicit repair resets mod toggles, but keeps provider and Doctor exclusions.
	if p.store != nil && !opts.repair {
		choices = p.userModChoices(ctx, server.Id)
	}
	previous := opts.previous.GetPackraven().GetFiles()
	owned := make(map[string]bool)
	for _, rel := range opts.previous.GetPackFiles() {
		owned[rel] = true
	}
	replace := cfg.GetPackravenOverwriteMods() && !cfg.GetPackravenEditorMode()
	keep := func(rel string) bool {
		enabled, chosen := choices[path.Base(rel)]
		return !packravenProtected(rel, prefixes) && !minecraft.MatchesPatterns(path.Base(rel), excludes) && (!strings.HasPrefix(rel, "mods/") || !chosen || enabled)
	}
	// Stage ZIP overrides with the normal extractor so CRC failures cannot publish partial files.
	bundled := newPackFileSet(stage)
	if err := p.extractZipFiltered(reader, pack.Prefix, stage, false, excludes, func(rel string) bool {
		return !keep(rel)
	}, bundled); err != nil {
		return err
	}
	for _, rel := range bundled.list() {
		f, err := os.Open(filepath.Join(stage, rel))
		if err != nil {
			return err
		}
		h := newHasher("sha1")
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		state.Files[rel] = hex.EncodeToString(h.Sum(nil))
	}
	for _, file := range pack.Files {
		if keep(file.Path) {
			state.Files[file.Path] = file.SHA1
		}
	}
	publish := make(map[string]string)
	for rel, sum := range state.Files {
		info, err := packravenFileInfo(root, rel)
		if err != nil {
			return err
		}
		mod := strings.HasPrefix(rel, "mods/")
		if mod {
			disabledPath := path.Join("mods_disabled", strings.TrimPrefix(rel, "mods/"))
			disabled, err := packravenFileInfo(root, disabledPath)
			if err != nil {
				return err
			}
			suffixed, err := packravenFileInfo(root, rel+".disabled")
			if err != nil {
				return err
			}
			if !opts.repair {
				if disabled != nil || suffixed != nil || (cfg.GetPackravenEditorMode() && info == nil && previous[rel] != "") {
					continue
				}
			} else if info == nil {
				// Reuse a verified original rather than leaving an inactive duplicate.
				for _, candidate := range []string{disabledPath, rel + ".disabled"} {
					if verifyChecksum(filepath.Join(server.DataPath, candidate), &checksum{algo: "sha1", value: sum}) {
						publish[rel] = candidate
						break
					}
				}
				if publish[rel] != "" {
					continue
				}
			}
		}
		if info != nil {
			overwrite := opts.repair || (mod && replace && owned[rel]) || (opts.force && !mod)
			if !overwrite {
				if owned[rel] && previous[rel] == sum {
					opts.files.claim(filepath.Join(server.DataPath, rel))
				}
				continue
			}
			if verifyChecksum(filepath.Join(server.DataPath, rel), &checksum{algo: "sha1", value: sum}) {
				opts.files.claim(filepath.Join(server.DataPath, rel))
				continue
			}
		}
		publish[rel] = path.Join(stageRel, rel)
	}
	group, downloadCtx := errgroup.WithContext(ctx)
	group.SetLimit(packDownloadConcurrency)
	for _, file := range pack.Files {
		if publish[file.Path] == path.Join(stageRel, file.Path) {
			group.Go(func() error {
				return p.downloadPackraven(downloadCtx, server, file, filepath.Join(stage, file.Path))
			})
		}
	}
	if err := group.Wait(); err != nil {
		return err
	}
	for rel, source := range publish {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := root.MkdirAll(path.Dir(rel), 0755); err != nil {
			return err
		}
		if err := renamePackravenFile(root, source, rel); err != nil {
			return err
		}
		opts.files.claim(filepath.Join(server.DataPath, rel))
	}
	if opts.repair {
		return p.disableExtraPackravenMods(ctx, server, root, state.Files)
	}
	return nil
}

// Windows can reject handle-relative renames on some filesystems.
func renamePackravenFile(root *os.Root, from, to string) error {
	err := root.Rename(from, to)
	if err == nil || runtime.GOOS != "windows" || !errors.Is(err, syscall.Errno(6)) {
		return err
	}
	if _, err := packravenFileInfo(root, from); err != nil {
		return err
	}
	if _, err := packravenFileInfo(root, to); err != nil {
		return err
	}
	return os.Rename(joinData(root.Name(), from), joinData(root.Name(), to))
}

func (p *Provisioner) disableExtraPackravenMods(ctx context.Context, server *v1.Server, root *os.Root, managed map[string]string) error {
	entries, err := fs.ReadDir(root.FS(), "mods")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.EqualFold(path.Ext(name), ".jar") || managed["mods/"+name] != "" {
			continue
		}
		if _, err := packravenFileInfo(root, "mods/"+name); err != nil {
			return err
		}
		target := "mods_disabled/" + name
		if info, err := packravenFileInfo(root, target); err != nil {
			return err
		} else if info != nil {
			return fmt.Errorf("disabled copy of %s already exists", name)
		}
		if err := root.MkdirAll("mods_disabled", 0755); err != nil {
			return err
		}
		if err := renamePackravenFile(root, "mods/"+name, target); err != nil {
			return err
		}
		p.action(ctx, server, "provisioner", v1.ServerActionKind_SERVER_ACTION_KIND_MOD_DISABLE, metrics.Attrs{"file": name}, "disabled extra mod %s during repair", name)
	}
	return nil
}
