// Native ownership fingerprints for Packraven's remote and bundled managed files.
package provisioner

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"

	pkgfiles "github.com/discohaus/discopanel/pkg/files"
	"github.com/discohaus/discopanel/pkg/runtimespec"
)

const (
	packravenRecordPath     = runtimespec.StateDir + "/packraven-files.json"
	maxPackravenRecordBytes = 32 << 20
)

type packravenFingerprint struct {
	SHA1           string `json:"sha1"`
	Size           int64  `json:"size"`
	VerifyOnEnable bool   `json:"verify_on_enable,omitempty"`
}

type packravenRecord map[string]packravenFingerprint

// Old hashes supplement (not replace) DiscoPanel's installed PackFiles list.
func readPackravenRecord(dataPath string) (packravenRecord, error) {
	root, err := os.OpenRoot(dataPath)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := packravenFileInfo(root, packravenRecordPath)
	if err != nil || info == nil {
		return nil, err
	}
	if info.Size() > maxPackravenRecordBytes {
		return nil, fmt.Errorf("Packraven file record exceeds size limit")
	}
	f, err := root.Open(packravenRecordPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPackravenRecordBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPackravenRecordBytes {
		return nil, fmt.Errorf("Packraven file record exceeds size limit")
	}
	var record packravenRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, err
	}
	if len(record) > maxPackravenManifestFiles {
		return nil, fmt.Errorf("Packraven file record exceeds file count limit")
	}
	for rel, fingerprint := range record {
		sum, err := hex.DecodeString(fingerprint.SHA1)
		if !validPackravenPath(rel) || err != nil || len(sum) != 20 || fingerprint.Size < 0 || fingerprint.Size > pkgfiles.MaxExtractBytes {
			return nil, fmt.Errorf("invalid Packraven file record entry %q", rel)
		}
	}
	return record, nil
}

// Atomically publish the fingerprints only after provisioning succeeds.
func writePackravenRecord(dataPath string, record packravenRecord) error {
	root, err := os.OpenRoot(dataPath)
	if err != nil {
		return err
	}
	defer root.Close()
	_, err = packravenFileInfo(root, packravenRecordPath)
	if err != nil {
		return err
	}
	if record == nil {
		err := root.Remove(packravenRecordPath)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if len(data) > maxPackravenRecordBytes {
		return fmt.Errorf("Packraven file record exceeds size limit")
	}
	if err := root.MkdirAll(runtimespec.StateDir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Join(dataPath, runtimespec.StateDir), "packraven-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return root.Rename(path.Join(runtimespec.StateDir, filepath.Base(tmp.Name())), packravenRecordPath)
}

// The generic sweep still only considers previously claimed paths. For
// fingerprinted Packraven files, remove them only if still unmodified.
func packravenMayRemove(dataPath, rel string, fingerprint packravenFingerprint) bool {
	root, err := os.OpenRoot(dataPath)
	if err != nil {
		return false
	}
	defer root.Close()
	match, err := packravenFileMatches(root, rel, fingerprint)
	return err == nil && match
}
