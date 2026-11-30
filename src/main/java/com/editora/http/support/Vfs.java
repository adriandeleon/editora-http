package com.editora.http.support;

import java.nio.file.FileSystems;
import java.nio.file.Path;

import org.jspecify.annotations.Nullable;

/**
 * The part of Editora's {@code com.editora.vfs.Vfs} the engine uses: whether a path lives on the default
 * filesystem. Same rule as Editora's: anything on another {@link java.nio.file.FileSystem} (SFTP) is remote.
 */
public final class Vfs {

    private Vfs() {}

    public static boolean isLocal(@Nullable Path path) {
        return path == null || path.getFileSystem() == FileSystems.getDefault();
    }

    /** True when {@code path} is on a remote (non-default) filesystem. */
    public static boolean isRemote(@Nullable Path path) {
        return !isLocal(path);
    }
}
