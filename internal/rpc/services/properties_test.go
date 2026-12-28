package services

import (
	"path/filepath"
	"testing"

	"connectrpc.com/connect"
	"github.com/discohaus/discopanel/pkg/config"

	storage "github.com/discohaus/discopanel/internal/db"
	v1 "github.com/discohaus/discopanel/pkg/proto/discopanel/v1"
	"github.com/discohaus/discopanel/pkg/runtimespec"
)

func TestGetServerKeepsConfiguredModpackVersionSeparate(t *testing.T) {
	cfg := &config.Config{}
	cfg.Database.Path = filepath.Join(t.TempDir(), "panel.db")
	cfg.Database.AutoMigrate = true
	store, err := storage.NewSQLiteStore(cfg)
	mustOK(t, err)
	defer store.Close()
	ctx := t.Context()
	server := &v1.Server{Id: "srv", Name: "BMC4", DataPath: t.TempDir(), ModpackId: "pack", ModLoader: v1.ModLoader_MOD_LOADER_AUTO_CURSEFORGE}
	mustOK(t, store.CreateServer(ctx, server))
	props, err := store.GetServerProperties(ctx, server.Id)
	mustOK(t, err)
	svc := &ServerService{store: store}
	req := connect.NewRequest(&v1.GetServerRequest{Id: server.Id})
	for _, tc := range []struct{ installed, configured string }{
		{"", "v66"}, {"v67", "v66"}, {"v66", "v66"},
	} {
		server.ModpackVersionId = tc.installed
		mustOK(t, store.UpdateServer(ctx, server))
		props.CfFileId = &tc.configured
		mustOK(t, store.UpdateServerProperties(ctx, props))
		res, err := svc.GetServer(ctx, req)
		mustOK(t, err)
		if res.Msg.Server.ModpackVersionId != tc.installed || res.Msg.ConfiguredModpackVersionId != tc.configured {
			t.Fatalf("unexpected installed or configured version: %v", res.Msg)
		}
	}
	zip := "pack.zip"
	props.CfModpackZip = &zip
	if got := configuredModpackVersion(server, props); got != "" {
		t.Fatalf("manual archive exposed a catalog pin: %s", got)
	}
}

func TestPackravenPropertiesBeforeInstallation(t *testing.T) {
	server := &v1.Server{Id: "test", DataPath: t.TempDir()}
	cfg := &v1.ServerProperties{ServerId: server.Id}
	check := func(repair bool) {
		t.Helper()
		categories, err := serverPropertyCategories(cfg, server, hasInstalledPackraven(server))
		mustOK(t, err)
		for _, category := range categories {
			if category.Name == "Packraven" {
				if len(category.Properties) != 4 || category.SupportsModpackRepair != repair {
					t.Fatalf("unexpected Packraven category: %v", category)
				}
				for _, prop := range category.Properties {
					if prop.Key == "packravenBackupUpdate" && prop.GetDefaultValue() != "true" {
						t.Fatal("backup before modpack update must default to enabled")
					}
				}
				return
			}
			if category.SupportsModpackRepair {
				t.Fatalf("unexpected repair action in %s", category.Name)
			}
		}
		t.Fatal("missing Packraven category")
	}
	check(false)
	mustOK(t, runtimespec.WriteManifest(server.DataPath, &v1.Manifest{Version: 1}))
	check(false)
	mustOK(t, runtimespec.WriteManifest(server.DataPath, &v1.Manifest{Version: 1, Packraven: &v1.PackravenState{}}))
	check(true)

	global, err := buildPropertyCategories(&v1.ServerProperties{ServerId: storage.GlobalSettingsID}, nil)
	mustOK(t, err)
	for _, category := range global {
		if category.Name == "Packraven" {
			t.Fatal("Packraven settings must be per server")
		}
	}
}

func TestPackravenPreferencesOnlyAffectInstalledPacks(t *testing.T) {
	updates := map[string]string{"packravenEditorMode": "true"}
	if affectsRunningServer(updates, false) || !affectsRunningServer(updates, true) {
		t.Fatal("unexpected restart policy for Packraven settings")
	}
	updates["motd"] = "Changed"
	if !affectsRunningServer(updates, false) {
		t.Fatal("mixed changes should still apply to the running server")
	}
}
