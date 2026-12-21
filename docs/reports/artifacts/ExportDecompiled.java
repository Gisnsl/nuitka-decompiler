import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

public class ExportDecompiled extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outPath = args.length > 0 ? args[0] : "/tmp/ghidra-decompiled.c";
        List<Function> funcs = new ArrayList<>();
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            if (!f.isExternal()) funcs.add(f);
        }
        funcs.sort(Comparator.comparingLong((Function f) -> f.getBody().getNumAddresses()).reversed());
        try (PrintWriter out = new PrintWriter(new FileWriter(outPath))) {
            out.println("// ExportDecompiled: program=" + currentProgram.getName()
                + " language=" + currentProgram.getLanguageID()
                + " non-external functions=" + funcs.size());
            out.println("// Largest 15 functions (name address body_bytes):");
            for (int i = 0; i < Math.min(15, funcs.size()); i++) {
                Function f = funcs.get(i);
                out.println("//   " + f.getName() + " " + f.getEntryPoint() + " " + f.getBody().getNumAddresses());
            }
            List<Function> targets = new ArrayList<>();
            for (Function f : funcs) {
                if (f.getName().contains("PyInit")) targets.add(f);
            }
            for (int i = 0; i < Math.min(3, funcs.size()); i++) {
                if (!targets.contains(funcs.get(i))) targets.add(funcs.get(i));
            }
            DecompInterface decomp = new DecompInterface();
            decomp.openProgram(currentProgram);
            for (Function f : targets) {
                out.println("\n// ===== " + f.getName() + " @ " + f.getEntryPoint()
                    + " body_bytes=" + f.getBody().getNumAddresses() + " =====");
                DecompileResults res = decomp.decompileFunction(f, 60, monitor);
                if (res != null && res.getDecompiledFunction() != null) {
                    String c = res.getDecompiledFunction().getC();
                    if (c.length() > 6000) c = c.substring(0, 6000) + "\n// ...[truncated at 6000 chars]\n";
                    out.println(c);
                } else {
                    out.println("// DECOMPILE FAILED: " + (res == null ? "null result" : res.getErrorMessage()));
                }
            }
            decomp.dispose();
        }
        println("ExportDecompiled wrote " + outPath + " functions=" + funcs.size());
    }
}
