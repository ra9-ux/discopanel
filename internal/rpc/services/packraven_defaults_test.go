package services

import (
	"testing"

	v1 "github.com/discohaus/discopanel/pkg/proto/discopanel/v1"
)

func TestPackravenGameplayDefaultsKeepSecurityAndNetwork(t *testing.T) {
	flight, online := false, true
	difficulty, motd := "easy", "A DiscoPanel Server"
	port := int32(25565)
	cfg := &v1.ServerProperties{
		AllowFlight: &flight, OnlineMode: &online, Difficulty: &difficulty, Motd: &motd, ServerPort: &port,
	}
	applyPackravenGameplayDefaults(cfg, map[string]string{
		"allow-flight": "true", "difficulty": "normal", "motd": "Better MC",
		"online-mode": "false", "server-port": "1234",
	})
	if !cfg.GetAllowFlight() || cfg.GetDifficulty() != "normal" || cfg.GetMotd() != "Better MC" ||
		!cfg.GetOnlineMode() || cfg.GetServerPort() != 25565 {
		t.Fatalf("incorrect new Packraven properties")
	}
	// A missing recommendation must preserve the panel value.
	applyPackravenGameplayDefaults(cfg, nil)
	if cfg.GetMotd() != "Better MC" {
		t.Fatal("missing recommendation overwrote an existing property")
	}
}
