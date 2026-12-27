package provisioner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
)

type packravenMove struct {
	source, target       string
	managed, skipExisting bool
}

// publishPackravenMoves preflights every destination, backs up replaced files
// and rolls back this publication if a rename or cancellation fails. It does
// not claim to roll back subsequent third-party loader installation steps.
func publishPackravenMoves(ctx context.Context, dataPath, stage string, moves []packravenMove) (keepStage bool, err error) {
	root, err := os.OpenRoot(dataPath)
	if err != nil {
		return false, err
	}
	defer root.Close()

	for _, move := range moves {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if _, err := packravenFileInfo(root, move.target); err != nil {
			return false, err
		}
		if info, err := packravenFileInfo(root, move.source); err != nil || info == nil {
			return false, fmt.Errorf("missing or invalid staged Packraven file %q: %v", move.target, err)
		}
		if err := root.MkdirAll(path.Dir(move.target), 0755); err != nil {
			return false, err
		}
	}
	if len(moves) == 0 {
		return false, ctx.Err()
	}
	if err := root.MkdirAll(path.Join(stage, "backup"), 0700); err != nil {
		return false, err
	}
	type undo struct {
		target, backup string
		installed      bool
	}
	var journal []undo
	// Named return values let the deferred rollback preserve backups on error.
	defer func() {
		if err == nil {
			return
		}
		for i := len(journal) - 1; i >= 0; i-- {
			entry := journal[i]
			if entry.installed {
				if removeErr := root.Remove(entry.target); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
					keepStage = true
					err = errors.Join(err, removeErr)
					continue
				}
			}
			if entry.backup != "" {
				if restoreErr := root.Rename(entry.backup, entry.target); restoreErr != nil {
					keepStage = true
					err = errors.Join(err, restoreErr)
				}
			}
		}
		if keepStage {
			err = fmt.Errorf("Packraven rollback was incomplete; recover backups from %q: %w", stage, err)
		}
	}()
	for i, move := range moves {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if move.managed {
			off, err := packravenDisabled(root, move.target)
			if err != nil {
				return false, err
			}
			if off {
				continue
			}
		}
		info, err := packravenFileInfo(root, move.target)
		if err != nil {
			return false, err
		}
		if info != nil && move.skipExisting {
			continue
		}
		entry := undo{target: move.target}
		if info != nil {
			entry.backup = path.Join(stage, "backup", fmt.Sprintf("%d", i))
			if err := root.Rename(move.target, entry.backup); err != nil {
				return false, err
			}
		}
		journal = append(journal, entry)
		if err := root.Rename(move.source, move.target); err != nil {
			return false, fmt.Errorf("publish Packraven file %q: %w", move.target, err)
		}
		journal[len(journal) - 1].installed = true
	}
	return false, ctx.Err()
}
