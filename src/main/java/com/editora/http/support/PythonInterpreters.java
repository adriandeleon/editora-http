package com.editora.http.support;

import java.util.List;
import java.util.Optional;

/** The one method of Editora's {@code com.editora.run.PythonInterpreters} that {@link NodeRuntimes} uses. */
public final class PythonInterpreters {

    private PythonInterpreters() {}

    /**
     * The absolute path of {@code name} on Editora's augmented PATH (login shell PATH, inherited PATH, the
     * usual install folders), or empty.
     */
    public static Optional<String> onAugmentedPath(String name) {
        List<String> resolved = ProcessRunner.resolveExecutable(List.of(name));
        String exe = resolved.isEmpty() ? name : resolved.get(0);
        return exe.equals(name) ? Optional.empty() : Optional.of(exe);
    }
}
