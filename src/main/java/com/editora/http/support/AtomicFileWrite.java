package com.editora.http.support;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.util.Arrays;
import java.util.function.BooleanSupplier;

/**
 * The two entry points of Editora's {@code com.editora.io.AtomicFileWrite} that the engine uses (response
 * redirects, {@code >>} and {@code >>!}), for local files. Editora's version also handles SFTP and keeps file
 * metadata across a document save; the engine only ever writes into the {@code .http} file's local folder.
 *
 * <p>Both stage the bytes in a temporary file beside the target, flush it to disk, ask {@code commit} once more,
 * then move it over the target atomically (plainly, where the filesystem has no atomic move).
 */
public final class AtomicFileWrite {

    private AtomicFileWrite() {}

    /**
     * Stages {@code bytes}, then replaces {@code file} only when {@code commit} still permits the write.
     *
     * @return true when the target was written; false when the staged write became obsolete
     */
    public static boolean writeIf(Path file, byte[] bytes, BooleanSupplier commit) throws IOException {
        Path target = target(file);
        Path tmp = stage(target, bytes);
        boolean moved = false;
        try {
            if (!commit.getAsBoolean()) {
                return false;
            }
            move(tmp, target);
            moved = true;
            return true;
        } finally {
            if (!moved) {
                Files.deleteIfExists(tmp);
            }
        }
    }

    /**
     * Replaces {@code file} with {@code replacementBytes} only while it still holds {@code expectedBytes} and
     * {@code commit} permits it, checked right before the move.
     */
    public static boolean replaceIfUnchanged(
            Path file, byte[] expectedBytes, byte[] replacementBytes, BooleanSupplier commit) throws IOException {
        Path target = target(file);
        Path tmp = stage(target, replacementBytes);
        boolean moved = false;
        try {
            if (!commit.getAsBoolean() || !Arrays.equals(expectedBytes, Files.readAllBytes(target))) {
                return false;
            }
            move(tmp, target);
            moved = true;
            return true;
        } finally {
            if (!moved) {
                Files.deleteIfExists(tmp);
            }
        }
    }

    private static Path target(Path file) throws IOException {
        Path target = Files.isSymbolicLink(file) ? file.toRealPath() : file;
        if (Files.exists(target, LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Not a regular file: " + target);
        }
        return target;
    }

    private static Path stage(Path target, byte[] bytes) throws IOException {
        Path dir = target.toAbsolutePath().getParent();
        if (dir == null || !Files.isDirectory(dir)) {
            throw new IOException("Cannot stage a safe write for " + target);
        }
        String name = String.valueOf(target.getFileName());
        if (name.length() > 96) {
            name = name.substring(0, 96);
        }
        Path tmp = Files.createTempFile(dir, "." + name + ".", ".editora-tmp");
        try {
            Files.write(tmp, bytes);
            try (FileChannel ch = FileChannel.open(tmp, StandardOpenOption.WRITE)) {
                ch.force(true);
            }
            copyPermissions(target, tmp);
            return tmp;
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(tmp);
            throw e;
        }
    }

    private static void move(Path tmp, Path target) throws IOException {
        try {
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void copyPermissions(Path from, Path to) {
        if (!Files.exists(from)) {
            return;
        }
        try {
            PosixFileAttributeView view = Files.getFileAttributeView(from, PosixFileAttributeView.class);
            if (view != null) {
                Files.setPosixFilePermissions(to, view.readAttributes().permissions());
            }
        } catch (IOException | UnsupportedOperationException ignored) {
            // best effort, as in Editora
        }
    }
}
