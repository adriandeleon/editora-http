package com.editora.http.support;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import javafx.application.Platform;

import org.jspecify.annotations.Nullable;

/**
 * The part of Editora's {@code com.editora.process.ProcessRunner} the {@code .http} engine uses: the child
 * environment ({@link #applyUserEnv(ProcessBuilder)}, the {@link #augmentedPath() augmented PATH}) and
 * {@link #resolveExecutable(List)}. The method bodies are Editora's, unchanged; running and capturing processes
 * (and the process registry behind them) are left out.
 */
public final class ProcessRunner {

    private ProcessRunner() {}


    /**
     * Applies the <b>parse-stable</b> child environment to {@code pb}: {@code LC_ALL=C} plus the
     * {@link #augmentedPath() augmented PATH}. Only for a process whose output Editora parses (a probe). A
     * long-lived or user-facing child — a language server, a debug adapter, a run, a build, a terminal, a
     * browser — must use {@link #applyUserEnv(ProcessBuilder)} instead: see the class comment.
     */
    public static void applyStandardEnv(ProcessBuilder pb) {
        applyStandardEnv(pb.environment());
    }

    /** {@link #applyStandardEnv(ProcessBuilder)} on a bare environment map (the form the unit tests drive). */
    static void applyStandardEnv(Map<String, String> env) {
        applyUserEnv(env);
        env.put("LC_ALL", "C");
    }

    /**
     * Applies the <b>user-facing</b> child environment to {@code pb}: only the {@link #augmentedPath()
     * augmented PATH} (so a GUI-launched app, whose inherited PATH omits Homebrew/Node/user-local dirs, can
     * still find tools). The locale is left exactly as the user has it, so the child reads and prints
     * non-ASCII paths and text the way it does in their terminal.
     */
    public static void applyUserEnv(ProcessBuilder pb) {
        applyUserEnv(pb.environment());
    }

    /** {@link #applyUserEnv(ProcessBuilder)} on a bare environment map. */
    public static void applyUserEnv(Map<String, String> env) {
        env.put(pathKey(env), augmentedPath());
        TELEMETRY_OPT_OUTS.forEach(env::putIfAbsent);
    }

    /**
     * The opt-outs of the tools Editora drives whose usage telemetry is on unless told otherwise: the .NET SDK
     * (csharp-ls, debugging and tests through {@code dotnet}) and PowerShell (PowerShell Editor Services, Run). Editora
     * sends no telemetry, and the tools it starts for you should not either; set the variable yourself to keep a
     * tool's own (a value already set is left alone). HN dry run, 2026-11-27.
     */
    static final Map<String, String> TELEMETRY_OPT_OUTS =
            Map.of("DOTNET_CLI_TELEMETRY_OPTOUT", "1", "POWERSHELL_TELEMETRY_OPTOUT", "1");

    /**
     * {@link #applyUserEnv(Map)} followed by a launcher's own {@code overrides} (a run configuration's
     * variables, a selected JDK), which therefore win — including over PATH. Returns {@code env}.
     */
    public static Map<String, String> applyUserEnv(Map<String, String> env, Map<String, String> overrides) {
        return childEnvironment(env, true, overrides);
    }

    /**
     * Turns the inherited environment {@code env} into the one a child is started with, in place, and returns
     * it: the augmented PATH, {@code LC_ALL=C} unless {@code userLocale}, then {@code overrides}. An override
     * whose value is {@code null} <em>removes</em> that variable from the inherited environment.
     */
    static Map<String, String> childEnvironment(
            Map<String, String> env, boolean userLocale, Map<String, String> overrides) {
        if (userLocale) {
            applyUserEnv(env);
        } else {
            applyStandardEnv(env);
        }
        if (overrides != null) {
            // A null value removes the variable: git's children must not inherit GIT_DIR and its relatives.
            overrides.forEach((key, value) -> {
                if (value == null) {
                    env.remove(key);
                } else {
                    env.put(key, value);
                }
            });
        }
        return env;
    }

    /** Common bin dirs a GUI-launched app's PATH usually lacks (Homebrew, Node installers, user-local). */
    private static final List<String> EXTRA_PATH_DIRS = List.of(
            "/opt/homebrew/bin",
            "/opt/homebrew/sbin", // Apple Silicon Homebrew
            "/usr/local/bin",
            "/usr/local/sbin", // Intel Homebrew / general
            "/opt/local/bin", // MacPorts
            System.getProperty("user.home") + "/.local/bin",
            System.getProperty("user.home") + "/bin",
            System.getProperty("user.home") + "/.volta/bin",
            System.getProperty("user.home") + "/.npm-global/bin",
            System.getProperty("user.home") + "/go/bin", // Go (gopls and other `go install` bins)
            System.getProperty("user.home") + "/.cargo/bin", // Rust (rust-analyzer, cargo-installed bins)
            System.getProperty("user.home") + "/.dotnet/tools", // .NET global tools (csharp-ls, etc.)
            System.getProperty("user.home") + "/.dotnet", // the SDK where Microsoft's dotnet-install script puts it
            // Editora-managed language servers dropped by scripts/install-*.sh (e.g. jdtls -> bin/jdtls).
            System.getProperty("user.home") + "/.editora/plugins/lsp/java/bin",
            System.getProperty("user.home") + "/.editora-dev/plugins/lsp/java/bin");

    private static volatile @Nullable String cachedPath;

    /**
     * The user's <em>login-shell</em> PATH (so a GUI-launched {@code .app} picks up version-manager dirs
     * like sdkman/nvm/fnm/asdf/volta and Homebrew that the profile sets — see {@link #loginShellPath()}),
     * then the inherited PATH, then any {@link #EXTRA_PATH_DIRS} that exist — de-duplicated, in that
     * priority order. Cached after the first call. Best warmed off the FX thread (see the warm-up in
     * {@code LspManager}) since the login-shell probe spawns a short-lived process.
     *
     * <p>The login-shell PATH is added <em>first</em>, on purpose: when a tool exists in both a
     * version-manager dir and a stock system dir (e.g. sdkman's {@code java/current/bin/java} is JDK 25
     * while {@code /usr/bin/java} is JDK 21), the user's shell resolves it to the version-manager copy, and
     * the app must match — otherwise the stripped inherited PATH a menu/desktop launcher hands the app
     * (which has {@code /usr/bin} but not the version-manager dir) would shadow it with the older system
     * copy, and a compact-source run would report the wrong Java version.
     */
    public static String augmentedPath() {
        String cached = cachedPath;
        if (cached != null) {
            return cached;
        }
        if (onFxThread()) {
            // Cold on the FX thread (PERF-01, Pauta 6.2.0): the login shell may take seconds. Answer with what is
            // known without it, start the warm-up, and let the next caller have the full PATH.
            warmAugmentedPathAsync();
            return provisionalPath();
        }
        BlockingSites.enter("ProcessRunner.augmentedPath");
        LinkedHashSet<String> dirs = new LinkedHashSet<>();
        // An environment Editora was started from (`source .venv/bin/activate && editora`) leads: the login
        // shell rebuilds PATH from the profile and loses the activation, and putting that first sent every
        // python3 lookup (Pyright's, Run's) to the system Python.
        dirs.addAll(activatedEnvironmentBins(System.getenv(), Os.isWindows()));
        addPathEntries(dirs, loginShellPath());
        addPathEntries(dirs, System.getenv("PATH"));
        for (String d : EXTRA_PATH_DIRS) {
            if (!dirs.contains(d) && Files.isDirectory(Path.of(d))) {
                dirs.add(d);
            }
        }
        String built = String.join(File.pathSeparator, dirs);
        cachedPath = built;
        return built;
    }

    /**
     * The augmented PATH without the login shell and without looking at the disk: the activated environment, the
     * inherited PATH, then every {@link #EXTRA_PATH_DIRS} folder (one that does not exist finds nothing). What an
     * FX caller gets while the real one is still being built.
     */
    static String provisionalPath() {
        LinkedHashSet<String> dirs = new LinkedHashSet<>(activatedEnvironmentBins(System.getenv(), Os.isWindows()));
        addPathEntries(dirs, System.getenv("PATH"));
        dirs.addAll(EXTRA_PATH_DIRS);
        return String.join(File.pathSeparator, dirs);
    }

    /** Set ({@code "true"}) by a command that runs without a window ({@code editora http}): no JavaFX is touched. */
    public static final String HEADLESS_PROPERTY = "editora.noFx";

    /** Whether this is the JavaFX application thread; false where the toolkit is not loaded (the CLI, tests). */
    private static boolean onFxThread() {
        if (Boolean.getBoolean(HEADLESS_PROPERTY)) {
            return false; // asking JavaFX would load its toolkit and native library, for nothing
        }
        try {
            return Platform.isFxApplicationThread();
        } catch (RuntimeException | LinkageError e) {
            return false;
        }
    }

    /** TEST SEAM — forgets the built PATH, so the next {@link #augmentedPath()} builds it again. */
    static void forgetAugmentedPathForTest() {
        cachedPath = null;
        PATH_WARM_STARTED.set(false);
    }

    /**
     * The executable folders of an activated Python environment in {@code env}: {@code $VIRTUAL_ENV} then
     * {@code $CONDA_PREFIX} ({@code bin}, or on Windows {@code Scripts} plus a conda root's own folder). Pure.
     */
    static List<String> activatedEnvironmentBins(Map<String, String> env, boolean windows) {
        List<String> out = new ArrayList<>();
        for (String var : List.of("VIRTUAL_ENV", "CONDA_PREFIX")) {
            String dir = env == null ? null : env.get(var);
            if (dir == null || dir.isBlank()) {
                continue;
            }
            String root = dir.strip();
            String sep = windows ? "\\" : "/";
            if (windows) {
                out.add(root + sep + "Scripts");
                if ("CONDA_PREFIX".equals(var)) {
                    out.add(root);
                }
            } else {
                out.add(root + sep + "bin");
            }
        }
        return List.copyOf(out);
    }

    private static final AtomicBoolean PATH_WARM_STARTED = new AtomicBoolean();

    /** Whether {@link #augmentedPath()} is known, so a lookup on it does not wait for the login shell (FX-safe). */
    public static boolean augmentedPathReady() {
        return cachedPath != null;
    }

    /**
     * Resolves and caches the {@link #augmentedPath() augmented PATH} on a virtual thread, once per process,
     * so the first caller on the FX thread (an LSP session start, Run, Build, Debug) does not wait for the
     * login shell. Idempotent and cheap to over-call; nothing is spawned when the PATH is already cached.
     */
    public static void warmAugmentedPathAsync() {
        if (cachedPath != null || !PATH_WARM_STARTED.compareAndSet(false, true)) {
            return;
        }
        Thread.ofVirtual().name("path-warmup").start(ProcessRunner::augmentedPath);
    }

    /** Splits a {@code PATH}-style string and adds each non-blank entry to {@code dirs} (set ⇒ de-dups). */
    private static void addPathEntries(LinkedHashSet<String> dirs, @Nullable String path) {
        if (path == null || path.isBlank()) {
            return;
        }
        for (String d : path.split(File.pathSeparator)) {
            if (!d.isBlank()) {
                dirs.add(d);
            }
        }
    }

    private static volatile boolean loginPathResolved;
    private static volatile @Nullable String loginShellPath;

    /**
     * The {@code PATH} reported by the user's login shell, or {@code null} (Windows, no usable shell, or
     * the probe failed/timed out). A Finder-launched {@code .app} inherits a stripped PATH that omits
     * everything the user's shell profile adds — most importantly Node version managers (nvm/fnm/asdf)
     * whose bin dir is version-specific and so can't be hardcoded in {@link #EXTRA_PATH_DIRS}. Running an
     * interactive login shell once and reading its {@code $PATH} recovers all of them at a stroke (the
     * approach VS Code's {@code resolveShellEnv} uses). Resolved once and cached.
     */
    private static @Nullable String loginShellPath() {
        if (loginPathResolved) {
            return loginShellPath;
        }
        synchronized (ProcessRunner.class) {
            if (loginPathResolved) {
                return loginShellPath;
            }
            loginShellPath = queryLoginShellPath();
            loginPathResolved = true;
            return loginShellPath;
        }
    }

    private static final String PATH_MARK_BEGIN = "__EDITORA_PATH_BEGIN__";
    private static final String PATH_MARK_END = "__EDITORA_PATH_END__";

    private static @Nullable String queryLoginShellPath() {
        if (Os.isWindows()) {
            return null; // Windows has no POSIX login-shell PATH convention
        }
        String shell = System.getenv("SHELL");
        if (shell == null || shell.isBlank()) {
            shell = "/bin/zsh";
        }
        if (!Files.isExecutable(Path.of(shell))) {
            return null;
        }
        // Interactive (-i) + login (-l) so the profile files that init version managers run; markers
        // fence the PATH off from any banner/prompt an interactive rc may print. printf is a shell
        // builtin, so it works even if PATH is empty. stderr is discarded and stdin is /dev/null so a
        // chatty or input-waiting rc can't block or hang us.
        List<String> cmd = List.of(
                shell, "-l", "-i", "-c", "printf '%s%s%s' '" + PATH_MARK_BEGIN + "' \"$PATH\" '" + PATH_MARK_END + "'");
        Process p = null;
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectInput(ProcessBuilder.Redirect.from(new File("/dev/null")));
            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
            p = BusyExecutable.start(pb);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            Process proc = p;
            Thread reader = new Thread(
                    () -> {
                        try (InputStream in = proc.getInputStream()) {
                            in.transferTo(out);
                        } catch (IOException ignored) {
                            // process killed / pipe closed — partial output is handled by the marker parse
                        }
                    },
                    "login-shell-path-reader");
            reader.setDaemon(true);
            reader.start();
            if (!p.waitFor(5, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return null;
            }
            reader.join(500);
            return extractMarked(out.toString(StandardCharsets.UTF_8), PATH_MARK_BEGIN, PATH_MARK_END);
        } catch (IOException e) {
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } finally {
            if (p != null && p.isAlive()) {
                p.destroyForcibly();
            }
        }
    }

    /** Returns the substring of {@code s} strictly between {@code begin} and {@code end}, or {@code null}
     *  if either marker is missing or the span is empty/blank. Pure — unit-tested. */
    static @Nullable String extractMarked(String s, String begin, String end) {
        if (s == null) {
            return null;
        }
        int i = s.indexOf(begin);
        if (i < 0) {
            return null;
        }
        int from = i + begin.length();
        int j = s.indexOf(end, from);
        if (j < 0) {
            return null;
        }
        String inner = s.substring(from, j);
        return inner.isBlank() ? null : inner;
    }

    /** Rewrites a bare command name (e.g. {@code mmdc}) to its absolute path on the augmented PATH, so it
     *  resolves even when the JVM's own PATH (a GUI-launched .app) lacks Homebrew/Node dirs. Leaves the
     *  command unchanged if it's already a path or can't be found (ProcessBuilder may still resolve it). */
    public static List<String> resolveExecutable(List<String> command) {
        if (command.isEmpty()) {
            return command;
        }
        String exe = command.get(0);
        if (exe.isEmpty() || exe.indexOf('/') >= 0 || exe.indexOf('\\') >= 0) {
            return command; // already an absolute/relative path
        }
        // On the FX thread a name nothing has looked up yet is left as it is (ProcessBuilder may still find it) and
        // looked up behind, on the full PATH, for the next ask (PERF-01, Pauta 6.2.0).
        String found = ON_PATH.get(exe);
        return found == null || found.equals(exe) ? command : rewriteFirst(command, found);
    }

    /**
     * A bare name's path on the augmented PATH (the name itself when it is not there). Looked up off the FX thread by
     * a launch's plan, answered from memory on it (PERF-01, Pauta 6.2.0).
     */
    private static final Looked<String, String> ON_PATH = new Looked<>(
            "PATH lookup",
            exe -> resolveExecutable(List.of(exe), augmentedPath(), Os.isWindows())
                    .get(0),
            null);

    /** Whether {@code exe}'s place on the PATH is known, so {@link #resolveExecutable(List)} answers it on FX. */
    public static boolean onPathKnown(String exe) {
        return exe.isEmpty() || exe.indexOf('/') >= 0 || exe.indexOf('\\') >= 0 || ON_PATH.knows(exe);
    }

    /**
     * As {@link #resolveExecutable(List)}, against the one folder {@code dir} instead of the augmented PATH: a bare
     * program found there is rewritten to its path there, anything else is left as it is.
     */
    public static List<String> resolveExecutableIn(List<String> command, Path dir) {
        if (command.isEmpty()) {
            return command;
        }
        String exe = command.get(0);
        if (exe.isEmpty() || exe.indexOf('/') >= 0 || exe.indexOf('\\') >= 0) {
            return command;
        }
        boolean windows = Os.isWindows();
        return resolveExecutable(command, dir.toString(), windows);
    }

    private static final List<String> WINDOWS_EXECUTABLE_EXTENSIONS = List.of(".exe", ".cmd", ".bat");

    /**
     * {@link #resolveExecutable(List)} against an explicit {@code path} and platform (the form the unit tests
     * drive).
     *
     * <p>On Windows the {@code .exe}/{@code .cmd}/{@code .bat} forms are tried <em>first</em>, and an
     * extension-less file is never taken: npm, Maven, Gradle, yarn and pnpm all ship a POSIX shell shim
     * ({@code npm}) beside the real launcher ({@code npm.cmd}), {@code Files.isExecutable} is true for any
     * ordinary file there, and {@code CreateProcess} cannot start the shim (error 193).
     */
    static List<String> resolveExecutable(List<String> command, String path, boolean windows) {
        String exe = command.get(0);
        String lower = exe.toLowerCase(Locale.ROOT);
        boolean hasWindowsExtension = WINDOWS_EXECUTABLE_EXTENSIONS.stream().anyMatch(lower::endsWith);
        // A POSIX shell on Windows is Git Bash, never the WSL launcher in System32 (see WindowsShells).
        boolean windowsShell = windows && WindowsShells.isPosixShell(exe);
        if (windowsShell) {
            String found = WindowsShells.find(
                    exe,
                    List.of(path.split(File.pathSeparator)),
                    WindowsShells.installRoots(System::getenv),
                    p -> isRegularFile(p));
            if (found != null) {
                return rewriteFirst(command, found);
            }
        }
        for (String dir : path.split(File.pathSeparator)) {
            if (dir.isBlank() || (windowsShell && WindowsShells.isSystemDir(dir))) {
                continue;
            }
            if (windows && !hasWindowsExtension) {
                for (String ext : WINDOWS_EXECUTABLE_EXTENSIONS) {
                    Path w = Path.of(dir, exe + ext);
                    if (Files.isRegularFile(w)) {
                        return rewriteFirst(command, w.toString());
                    }
                }
                continue;
            }
            Path candidate = Path.of(dir, exe);
            if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) {
                return rewriteFirst(command, candidate.toString());
            }
        }
        return command;
    }

    private static boolean isRegularFile(String path) {
        try {
            return Files.isRegularFile(Path.of(path));
        } catch (InvalidPathException e) {
            return false;
        }
    }

    private static List<String> rewriteFirst(List<String> command, String resolved) {
        List<String> out = new ArrayList<>(command);
        out.set(0, resolved);
        return out;
    }

    /** The PATH env key — case-insensitive on Windows, so reuse the existing key if the JVM has one. */
    private static String pathKey(Map<String, String> env) {
        for (String key : env.keySet()) {
            if (key.equalsIgnoreCase("PATH")) {
                return key;
            }
        }
        return "PATH";
    }
}
