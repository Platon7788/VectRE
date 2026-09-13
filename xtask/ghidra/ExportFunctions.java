// Headless export for `cargo xtask compare-ghidra` (stage B0, task 7).
//
// Ghidra is a measuring instrument here, not a dependency (spec B §6.4):
// after auto-analysis the script writes every function Ghidra found — entry
// point, body size, body ranges, name, thunk flag, prototype — and, for the
// first N non-thunk functions by address, the decompiler's verdict: did it
// finish, how many lines of C, how many `goto`s. Nothing is read back from
// the JSON by Ghidra; the Rust side (`xtask/src/ghidra.rs`) does the
// comparison.
//
// Arguments (all positional, via -postScript ExportFunctions.java <args>):
//   1. path of the JSON file to write (required)
//   2. cap on the number of functions to decompile, by address; 0 = all
//      (default 500 — lua-x64-O2 has a few thousand functions and the
//      decompiler is the slow part)
//   3. "c" to include the decompiled C text of each decompiled function
//      (used for the trap binaries, where the text itself is the evidence)
//
//@category VectRE

import java.io.BufferedWriter;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class ExportFunctions extends GhidraScript {

    /** Seconds the decompiler may spend on one function before it counts as a timeout. */
    private static final int DECOMPILE_TIMEOUT_S = 30;

    private static final Pattern GOTO = Pattern.compile("\\bgoto\\b");

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            throw new IllegalArgumentException("ExportFunctions.java <out.json> [decompile-limit] [c]");
        }
        String outPath = args[0];
        int limit = args.length >= 2 ? Integer.parseInt(args[1]) : 500;
        boolean withC = args.length >= 3 && args[2].equals("c");

        try (Writer w = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(outPath), StandardCharsets.UTF_8))) {
            w.write("{\"program\":");
            w.write(quote(currentProgram.getName()));
            w.write(",\"base\":");
            w.write(Long.toString(currentProgram.getImageBase().getOffset()));
            w.write(",\"language\":");
            w.write(quote(currentProgram.getLanguageID().getIdAsString()));

            // ── functions ─────────────────────────────────────────────────
            w.write(",\"functions\":[");
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            boolean first = true;
            int total = 0;
            while (it.hasNext() && !monitor.isCancelled()) {
                Function f = it.next();
                if (!first) w.write(",");
                first = false;
                total++;
                w.write("{\"addr\":");
                w.write(Long.toString(f.getEntryPoint().getOffset()));
                w.write(",\"len\":");
                w.write(Long.toString(f.getBody().getNumAddresses()));
                w.write(",\"name\":");
                w.write(quote(f.getName()));
                w.write(",\"thunk\":");
                w.write(f.isThunk() ? "true" : "false");
                w.write(",\"signature\":");
                w.write(quote(f.getSignature().getPrototypeString()));
                w.write(",\"ranges\":[");
                boolean firstRange = true;
                for (AddressRange r : f.getBody()) {
                    if (!firstRange) w.write(",");
                    firstRange = false;
                    w.write("[");
                    w.write(Long.toString(r.getMinAddress().getOffset()));
                    w.write(",");
                    w.write(Long.toString(r.getMaxAddress().getOffset() + 1));
                    w.write("]");
                }
                w.write("]}");
            }
            w.write("]");
            println("ExportFunctions: " + total + " functions");

            // ── decompiled ────────────────────────────────────────────────
            w.write(",\"decompile_limit\":");
            w.write(Integer.toString(limit));
            w.write(",\"decompiled\":[");
            DecompInterface ifc = new DecompInterface();
            ifc.setOptions(new DecompileOptions());
            ifc.toggleCCode(true);
            ifc.setSimplificationStyle("decompile");
            long started = System.currentTimeMillis();
            int done = 0;
            try {
                if (!ifc.openProgram(currentProgram)) {
                    throw new IllegalStateException("decompiler failed to open the program: "
                            + ifc.getLastMessage());
                }
                it = currentProgram.getFunctionManager().getFunctions(true);
                first = true;
                while (it.hasNext() && !monitor.isCancelled()) {
                    if (limit > 0 && done >= limit) break;
                    Function f = it.next();
                    if (f.isThunk()) continue; // nothing to decompile: `jmp [IAT]`
                    DecompileResults res = ifc.decompileFunction(f, DECOMPILE_TIMEOUT_S, monitor);
                    done++;
                    if (!first) w.write(",");
                    first = false;
                    w.write("{\"addr\":");
                    w.write(Long.toString(f.getEntryPoint().getOffset()));
                    boolean ok = res != null && res.decompileCompleted()
                            && res.getDecompiledFunction() != null;
                    w.write(",\"ok\":");
                    w.write(ok ? "true" : "false");
                    if (ok) {
                        String c = res.getDecompiledFunction().getC();
                        w.write(",\"goto_count\":");
                        w.write(Integer.toString(countGotos(c)));
                        w.write(",\"lines\":");
                        w.write(Integer.toString(countLines(c)));
                        if (withC) {
                            w.write(",\"c\":");
                            w.write(quote(c));
                        }
                    } else {
                        w.write(",\"goto_count\":0,\"lines\":0,\"error\":");
                        w.write(quote(res == null ? "no result" : String.valueOf(res.getErrorMessage())));
                    }
                    w.write("}");
                }
            } finally {
                ifc.dispose();
            }
            long elapsed = System.currentTimeMillis() - started;
            w.write("],\"decompile_ms\":");
            w.write(Long.toString(elapsed));
            w.write("}\n");
            println("ExportFunctions: decompiled " + done + " functions in " + elapsed + " ms -> " + outPath);
        }
    }

    /** Number of `goto` statements in the C text; comment lines (the decompiler's WARNING blocks) are skipped. */
    private static int countGotos(String c) {
        int n = 0;
        for (String line : c.split("\n")) {
            String t = line.trim();
            if (t.startsWith("/*") || t.startsWith("*") || t.startsWith("//")) continue;
            Matcher m = GOTO.matcher(line);
            while (m.find()) n++;
        }
        return n;
    }

    private static int countLines(String c) {
        if (c.isEmpty()) return 0;
        int n = 1;
        for (int i = 0; i < c.length(); i++) {
            if (c.charAt(i) == '\n') n++;
        }
        return n;
    }

    private static String quote(String s) {
        StringBuilder b = new StringBuilder(s.length() + 2);
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            switch (ch) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (ch < 0x20) {
                        b.append(String.format("\\u%04x", (int) ch));
                    } else {
                        b.append(ch);
                    }
            }
        }
        b.append('"');
        return b.toString();
    }
}
