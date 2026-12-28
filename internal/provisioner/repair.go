package provisioner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/discohaus/discopanel/internal/metrics"
	v1 "github.com/discohaus/discopanel/pkg/proto/discopanel/v1"
	"github.com/discohaus/discopanel/pkg/runtimespec"
)

var ErrRepairUnavailable = errors.New("modpack repair unavailable")

// TODO: Extend modpack repair support to other modpack formats.
func (p *Provisioner) RepairModpack(ctx context.Context, server *v1.Server, cfg *v1.ServerProperties) error {
	lock := p.serverLock(server.Id)
	lock.Lock()
	defer lock.Unlock()
	if server.Status != v1.ServerStatus_SERVER_STATUS_STOPPED {
		return fmt.Errorf("%w: stop the server first", ErrRepairUnavailable)
	}
	manifest, err := runtimespec.ReadManifest(server.DataPath)
	if err != nil {
		return err
	}
	state := manifest.GetPackraven()
	if state == nil || !validPackravenDigest(state.ArchiveSha256) {
		return fmt.Errorf("%w: no installed Packraven archive", ErrRepairUnavailable)
	}
	if cfg.GetPackravenEditorMode() {
		return fmt.Errorf("%w: Repair is disabled while Editor mode is enabled.", ErrRepairUnavailable)
	}
	root, err := os.OpenRoot(server.DataPath)
	if err != nil {
		return err
	}
	defer root.Close()
	rel := packravenArchive(state.ArchiveSha256)
	if _, err := packravenFileInfo(root, rel); err != nil {
		return err
	}
	p.progress(server, "repairing installed Packraven modpack...")
	opts := packInstallOpts{repair: true, previous: manifest, files: newPackFileSet(server.DataPath)}
	result, err := p.installPackArchive(ctx, server, cfg, filepath.Join(server.DataPath, rel), opts)
	if err != nil {
		return err
	}
	if p.store != nil {
		// Clear only the disabled choices for originals actually restored by this repair.
		mods, err := p.store.ListServerMods(ctx, server.Id)
		if err != nil {
			return err
		}
		for _, mod := range mods {
			if mod.Enabled || result.Packraven.Files["mods/"+mod.FileName] == "" {
				continue
			}
			mod.Enabled = true
			if err := p.store.SaveModChoice(ctx, mod); err != nil {
				return fmt.Errorf("restoring mod choice for %s: %w", mod.FileName, err)
			}
			p.action(ctx, server, "provisioner", v1.ServerActionKind_SERVER_ACTION_KIND_MOD_ENABLE, metrics.Attrs{"file": mod.FileName}, "restored original mod %s during repair", mod.FileName)
		}
	}
	manifest.PackFiles = opts.files.list()
	manifest.Packraven = result.Packraven
	if err := runtimespec.WriteManifest(server.DataPath, manifest); err != nil {
		return err
	}
	p.action(ctx, server, "provisioner", v1.ServerActionKind_SERVER_ACTION_KIND_PROVISION_INSTALL, metrics.Attrs{"operation": "repair"}, "repaired installed Packraven modpack (%d managed files)", len(manifest.PackFiles))
	return nil
}
