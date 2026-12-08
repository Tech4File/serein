import com.sun.source.tree.ClassTree;
import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.LineMap;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.Tree;
import com.sun.source.tree.VariableTree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TreeScanner;
import com.sun.source.util.Trees;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

/**
 * Syntax and duplicate-member gate for Android sources that cannot be resolved here (no Android SDK).
 *
 * It runs javac's parser without symbol resolution, catching unbalanced braces, bad lambdas,
 * stray tokens, malformed generics, and duplicate method/field declarations within a class —
 * while tolerating missing imports and types. Full compilation still needs the Android SDK/NDK.
 */
public final class ParseCheck {
    public static void main(String[] args) throws IOException {
        if (args.length == 0) {
            System.err.println("usage: java ParseCheck <file.java>...");
            System.exit(2);
        }
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            System.err.println("parse check skipped: no system Java compiler");
            System.exit(3);
        }
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        List<Path> paths = new ArrayList<>();
        for (String argument : args) paths.add(Path.of(argument));
        int failed = 0;
        try (StandardJavaFileManager files = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
            for (Path path : paths) {
                if (!Files.isRegularFile(path)) {
                    System.err.println("missing source: " + path);
                    failed++;
                    continue;
                }
                diagnosticStart();
                DiagnosticCollector<JavaFileObject> one = new DiagnosticCollector<>();
                Iterable<? extends JavaFileObject> units = files.getJavaFileObjects(path.toFile());
                JavacTask task = (JavacTask) compiler.getTask(null, files, one, List.of("-proc:none"), null, units);
                Iterable<? extends CompilationUnitTree> parsed;
                try {
                    parsed = task.parse();
                } catch (IOException io) {
                    System.err.println("parse failed: " + path + ": " + io.getMessage());
                    failed++;
                    continue;
                }
                int errors = 0;
                for (Diagnostic<? extends JavaFileObject> diagnostic : one.getDiagnostics()) {
                    if (diagnostic.getKind() != Diagnostic.Kind.ERROR) continue;
                    errors++;
                    System.err.println(path.getFileName() + ":" + diagnostic.getLineNumber() + ": "
                            + diagnostic.getMessage(null));
                }
                Trees trees = Trees.instance(task);
                SourcePositions positions = trees.getSourcePositions();
                for (CompilationUnitTree unit : parsed) {
                    LineMap lineMap = unit.getLineMap();
                    final int[] dupErrors = {0};
                    unit.accept(new TreeScanner<Void, Void>() {
                        @Override
                        public Void visitClass(ClassTree node, Void unused) {
                            Map<String, Long> methods = new HashMap<>();
                            Map<String, Long> fields = new HashMap<>();
                            for (Tree member : node.getMembers()) {
                                long pos = positions.getStartPosition(unit, member);
                                long line = (pos >= 0 && lineMap != null) ? lineMap.getLineNumber(pos) : -1;
                                if (member instanceof MethodTree) {
                                    MethodTree method = (MethodTree) member;
                                    StringBuilder sig = new StringBuilder(method.getName().toString()).append('(');
                                    for (int i = 0; i < method.getParameters().size(); i++) {
                                        if (i > 0) sig.append(',');
                                        Tree type = method.getParameters().get(i).getType();
                                        sig.append(type == null ? "?" : type.toString());
                                    }
                                    sig.append(')');
                                    String key = sig.toString();
                                    Long prev = methods.putIfAbsent(key, line);
                                    if (prev != null) {
                                        dupErrors[0]++;
                                        System.err.println(path.getFileName() + ":" + line
                                                + ": duplicate method " + key + " in class "
                                                + node.getSimpleName() + " (first declared at line " + prev + ")");
                                    }
                                } else if (member instanceof VariableTree) {
                                    VariableTree field = (VariableTree) member;
                                    String key = field.getName().toString();
                                    Long prev = fields.putIfAbsent(key, line);
                                    if (prev != null) {
                                        dupErrors[0]++;
                                        System.err.println(path.getFileName() + ":" + line
                                                + ": duplicate field " + key + " in class "
                                                + node.getSimpleName() + " (first declared at line " + prev + ")");
                                    }
                                }
                            }
                            return super.visitClass(node, unused);
                        }
                    }, null);
                    errors += dupErrors[0];
                }
                if (errors > 0) failed++;
            }
        }
        if (failed > 0) {
            System.err.println("Java syntax check failed for " + failed + " file(s).");
            System.exit(1);
        }
        System.out.println("Java syntax check passed for " + paths.size() + " source files (parse + duplicate-member check, no SDK resolution).");
    }

    private static void diagnosticStart() { }
}
