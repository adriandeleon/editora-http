package com.editora.http.support;

import java.nio.file.Path;

import org.jspecify.annotations.Nullable;

/**
 * The part of Editora's {@code com.editora.config.ConfigManager} the engine uses: where the config directory is,
 * for the CLI's script cache. Same precedence as Editora ({@code --config-dir} &gt; {@code --dev} &gt;
 * {@code EDITORA_CONFIG_DIR} &gt; {@code ~/.editora}), unless an embedding app names its own with
 * {@link #useConfigDir(Path)}.
 */
public final class ConfigManager {

    public static final String APP_DIR_NAME = ".editora";
    public static final String APP_DIR_NAME_DEV = ".editora-dev";

    private static volatile @Nullable Path appConfigDir;

    private ConfigManager() {}

    /** An embedding application's own config directory; {@code null} restores Editora's. */
    public static void useConfigDir(@Nullable Path dir) {
        appConfigDir = dir == null ? null : dir.toAbsolutePath().normalize();
    }

    public static Path configDirFor(@Nullable String cliConfigDir, boolean dev) {
        if (cliConfigDir != null && !cliConfigDir.isBlank()) {
            return Path.of(cliConfigDir.trim()).toAbsolutePath().normalize();
        }
        Path app = appConfigDir;
        if (app != null && !dev) {
            return app;
        }
        return resolveConfigDir(System.getenv("EDITORA_CONFIG_DIR"), System.getProperty("user.home"), dev)
                .toAbsolutePath()
                .normalize();
    }

    static Path resolveConfigDir(@Nullable String editoraHome, @Nullable String userHome, boolean dev) {
        String home = userHome == null || userHome.isBlank() ? "." : userHome;
        if (dev) {
            return Path.of(home, APP_DIR_NAME_DEV);
        }
        if (editoraHome != null && !editoraHome.isBlank()) {
            return Path.of(editoraHome.trim());
        }
        return Path.of(home, APP_DIR_NAME);
    }
}
