package provisioner

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/discohaus/discopanel/internal/netguard"
	v1 "github.com/discohaus/discopanel/pkg/proto/discopanel/v1"
)

// Pack URLs are untrusted, including every redirect. Never delegate DNS to a proxy.
var packravenClient = &http.Client{
	Transport: netguard.PublicTransport(),
	Timeout:   15 * time.Minute,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 || !validPackravenURL(req.URL.String()) {
			return fmt.Errorf("unsafe Packraven redirect")
		}
		return nil
	},
}

func (p *Provisioner) downloadPackraven(ctx context.Context, server *v1.Server, file packravenFile, dest string) error {
	if !validPackravenURL(file.URL) {
		return fmt.Errorf("invalid Packraven URL for %s", file.Path)
	}
	sum := &checksum{algo: "sha1", value: file.SHA1}
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return err
	}
	if p.casGet(dest, sum) {
		info, err := os.Stat(dest)
		if err != nil {
			return err
		}
		if info.Size() != file.Size {
			return fmt.Errorf("Packraven size mismatch for %s", file.Path)
		}
		return nil
	}
	report := p.reporter(server, file.Path)
	return retryTransient(ctx, func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, file.URL, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", p.cfg.Server.UserAgent)
		resp, err := packravenClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return &httpStatusError{url: file.URL, status: resp.StatusCode}
		}
		return p.saveDownload(resp, file.URL, dest, sum, report, file.Size)
	})
}
