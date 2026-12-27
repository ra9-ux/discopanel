package provisioner

import (
	"archive/zip"
	"testing"
)

func TestPackravenRecommendations(t *testing.T) {
	for _, tc := range []struct {
		name, script, args string
		graal, ram         int
	}{
		{"BMC4", "GRAALVM=\"21\"\n", "-Xmx6G\n-XX:-UseBASE64Intrinsics\n", 21, 8192},
		{"GraalVM patch release", "GRAALVM=\"21.0.7\"\n", "", 21, 0},
		{"GraalVM minor release", "GRAALVM='25.1'\n", "", 25, 0},
		{"GraalVM invalid suffix", "GRAALVM=\"21.0.7.1\"\n", "", 0, 0},
		{"GraalVM mismatched quotes", "GRAALVM='21.0.7\"\n", "", 0, 0},
		{"comments", "# GRAALVM=25\nGRAALVM='21'\r\n", "# -Xmx32G\n-Xmx1024M\n", 21, 1366},
		{"shell", "GRAALVM=$(touch /tmp/not-run)\n", "-Xmx6G -javaagent:evil.jar\n", 0, 0},
		{"duplicates", "GRAALVM=21\nGRAALVM=25\n", "-Xmx6G\n-Xmx8G\n", 0, 0},
		{"bounds", "GRAALVM=\n", "-Xmx99999G\n", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := writePackravenTestArchive(t,
				packravenTestEntry{name: "pack/run.sh", body: tc.script},
				packravenTestEntry{name: "pack/user_jvm_args.txt", body: tc.args},
			)
			reader, err := zip.OpenReader(archive)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			graal, ram := packravenRecommendations(&reader.Reader, "pack/")
			if graal != tc.graal || ram != tc.ram {
				t.Fatalf("got GraalVM %d / %d MB; want %d / %d MB", graal, ram, tc.graal, tc.ram)
			}
		})
	}
}

func TestPackravenGameplayAndJVMAdvice(t *testing.T) {
	archive := writePackravenTestArchive(t,
		packravenTestEntry{name: packravenDownloadList, body: "# bundled"},
		packravenTestEntry{name: "packraven/forge-1.20.1-47.4.20-installer.jar", body: packravenTestForgeJar(t)},
		packravenTestEntry{name: "server.properties", body: "allow-flight=true\ndifficulty=normal\nmotd=Better MC\nonline-mode=false\nrcon.password=secret\nserver-port=1234\n"},
		packravenTestEntry{name: "user_jvm_args.txt", body: "# advice\n-Xmx6G\n-Xms4G\n-XX:-UseBASE64Intrinsics\n-javaagent:a.jar\n"},
	)
	insp, err := InspectPackArchive(archive)
	if err != nil {
		t.Fatal(err)
	}
	props := insp.PackravenGameplay
	if len(props) != 3 || props["allow-flight"] != "true" || props["difficulty"] != "normal" || props["motd"] != "Better MC" {
		t.Fatalf("unexpected safe Packraven properties: %v", props)
	}
	if insp.PackravenJVM != "-XX:-UseBASE64Intrinsics\n-javaagent:a.jar" || insp.RecommendedRAM != 8192 {
		t.Fatalf("unexpected JVM advice: %q, RAM: %d", insp.PackravenJVM, insp.RecommendedRAM)
	}
	ordinary := writePackravenTestArchive(t, packravenTestEntry{name: "server.properties", body: "allow-flight=true"})
	insp, err = InspectPackArchive(ordinary)
	if err != nil || len(insp.PackravenGameplay) != 0 || insp.PackravenJVM != "" {
		t.Fatalf("ordinary server pack must not receive Packraven defaults: %v, %v", insp, err)
	}
}

func TestPackravenGameplayAdviceRejectsAmbiguousValues(t *testing.T) {
	archive := writePackravenTestArchive(t,
		packravenTestEntry{name: packravenDownloadList, body: "# bundled"},
		packravenTestEntry{name: "server.properties", body: "allow-flight=true\nallow-flight=false\ndifficulty=unknown\nmotd=unsafe\\\n"},
	)
	insp, err := InspectPackArchive(archive)
	if err != nil || len(insp.PackravenGameplay) != 0 {
		t.Fatalf("invalid or duplicate values must be ignored: %v, %v", insp, err)
	}
}

func TestPackravenUnicodeMOTDAndServerAdvice(t *testing.T) {
	archive := writePackravenTestArchive(t,
		packravenTestEntry{name: packravenDownloadList, body: "# bundled"},
		packravenTestEntry{name: "server.properties", body: `motd=\u00A7aBienvenidos M\u00E9xico \uD83D\uDE00
gamemode=adventure
level-type=minecraft:flat
view-distance=8
simulation-distance=99
hardcore=true
online-mode=false
`},
		packravenTestEntry{name: "run.sh", body: `exec "$JAVA" @user_jvm_args.txt -jar server.jar nogui --demo 'some value' "$@"`},
	)
	insp, err := InspectPackArchive(archive)
	if err != nil {
		t.Fatal(err)
	}
	props := insp.PackravenGameplay
	if props["motd"] != "§aBienvenidos México 😀" || props["gamemode"] != "adventure" ||
		props["level-type"] != "minecraft:flat" || props["view-distance"] != "8" ||
		props["hardcore"] != "true" || props["simulation-distance"] != "" || props["online-mode"] != "" {
		t.Fatalf("unexpected gameplay advice: %v", props)
	}
	if got := escapePackravenMOTD(props["motd"]); got != `\u00A7aBienvenidos M\u00E9xico \uD83D\uDE00` {
		t.Fatalf("MOTD round-trip: %q", got)
	}
	if insp.PackravenArgs != "--demo 'some value'" {
		t.Fatalf("unexpected server args: %q", insp.PackravenArgs)
	}
	for _, bad := range []string{`\uD83D`, `\uDE00\uD83D`, `\u000Aonline-mode=false`, `\u005c`, `\n`, `\uZZZZ`} {
		if _, ok := decodePackravenMOTD(bad); ok {
			t.Fatalf("accepted unsafe MOTD %q", bad)
		}
	}
}

func TestPackravenInitialJVMOptions(t *testing.T) {
	const flag = "-XX:-UseBASE64Intrinsics"
	for _, tc := range []struct {
		advice, existing string
		major            int
		want             string
	}{
		{flag+"\n-javaagent:evil.jar", "", 21, flag},
		{flag, "", 8, ""},
		{flag, "-XX:+UseG1GC", 21, "-XX:+UseG1GC"},
		{flag+" -javaagent:evil.jar", "", 21, ""},
		{flag+"\n-XX:+UseBASE64Intrinsics", "", 21, ""},
		{"-javaagent:evil.jar", "", 21, ""},
	} {
		if got := PackravenInitialJVMOptions(tc.advice, tc.major, tc.existing); got != tc.want {
			t.Fatalf("advice %q major %d: got %q want %q", tc.advice, tc.major, got, tc.want)
		}
	}
}
