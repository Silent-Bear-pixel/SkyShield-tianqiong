// Static queries for the firmware workbench. Never executes the target.
// @category SkyShield
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.MemoryBlock;
import com.google.gson.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class FirmwareQuery extends GhidraScript {
    private JsonObject request;
    private int offset;
    private static final int PAGE = 100;
    private Map<String, Object> row(Object... pairs) {
        Map<String, Object> value = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) value.put((String)pairs[i], pairs[i + 1]);
        return value;
    }
    private String text(String key) {
        return request.has(key) && !request.get(key).isJsonNull() ? request.get(key).getAsString() : "";
    }
    private String hex(Address address) { return "0x" + Long.toUnsignedString(address.getOffset(), 16); }
    private Map<String, Object> functionRow(Function function) {
        return row("name", function.getName(), "address", hex(function.getEntryPoint()),
                   "bodyBytes", function.getBody().getNumAddresses());
    }
    private Map<String, Object> functions(boolean search) throws Exception {
        List<Object> rows = new ArrayList<>(); int matched = 0; boolean more = false;
        String query = text("query").toLowerCase(Locale.ROOT);
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            if (search && !function.getName().toLowerCase(Locale.ROOT).contains(query)) continue;
            if (matched++ < offset) continue;
            if (rows.size() == PAGE) { more = true; break; }
            rows.add(functionRow(function));
        }
        return row("functions", rows, "functionCount", currentProgram.getFunctionManager().getFunctionCount(),
                   "nextOffset", offset + rows.size(), "hasMore", more);
    }
    private Function resolveFunction() throws Exception {
        String value = text("procedure");
        // A valid symbol can also look hexadecimal (e.g. "f" or "add").
        // Prefer the observed symbol unless the caller explicitly used 0x.
        if (!value.startsWith("0x")) {
            for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
                monitor.checkCancelled();
                if (function.getName().equals(value)) return function;
            }
        }
        if (value.matches("(?:0x)?[0-9a-fA-F]+")) {
            Address address = toAddr(value.replaceFirst("^0x", ""));
            Function function = currentProgram.getFunctionManager().getFunctionContaining(address);
            if (function != null) return function;
        }
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            if (function.getName().equals(value)) return function;
        }
        throw new IllegalArgumentException("Function not recovered; use list_procedures to select an observed address/name");
    }
    private Map<String, Object> varnode(Varnode node) {
        return row("address", node.getAddress().toString(), "size", node.getSize(),
                   "constant", node.isConstant(), "register", node.isRegister(), "unique", node.isUnique());
    }
    private Map<String, Object> decompile(boolean values) throws Exception {
        Function function = resolveFunction(); DecompInterface iface = new DecompInterface();
        try {
            if (!iface.openProgram(currentProgram)) throw new IllegalStateException(iface.getLastMessage());
            int seconds = request.has("decompileSeconds") ? request.get("decompileSeconds").getAsInt() : 120;
            if (seconds < 10 || seconds > 600) throw new IllegalArgumentException("decompileSeconds must be 10..600");
            DecompileResults result = iface.decompileFunction(function, seconds, monitor);
            if (!result.decompileCompleted()) {
                offset = 0; // Decompiled character/P-code offsets are not instruction offsets.
                Map<String, Object> fallback = disassembly(queryAddress(function.getEntryPoint()));
                fallback.put("decompilationError", result.getErrorMessage());
                fallback.put("analysisIncomplete", true);
                fallback.put("recovery", "Inspect the returned instructions; continue with disassemble at nextAddress, xrefs, security_map or a documented recover_function seed. Do not equate decompiler failure with absence of vulnerabilities.");
                return fallback;
            }
            Map<String, Object> out = functionRow(function);
            if (values) {
                List<Object> ops = new ArrayList<>(); int seen = 0; boolean more = false;
                Iterator<PcodeOpAST> iter = result.getHighFunction().getPcodeOps();
                while (iter.hasNext()) {
                    monitor.checkCancelled(); PcodeOpAST op = iter.next();
                    if (seen++ < offset) continue;
                    if (ops.size() == 1000) { more = true; break; }
                    List<Object> inputs = new ArrayList<>();
                    for (int i = 0; i < op.getNumInputs(); i++) inputs.add(varnode(op.getInput(i)));
                    ops.add(row("address", hex(op.getSeqnum().getTarget()), "order", op.getSeqnum().getTime(),
                        "opcode", op.getMnemonic(), "inputs", inputs,
                        "output", op.getOutput() == null ? null : varnode(op.getOutput())));
                }
                out.put("operations", ops); out.put("hasMore", more); out.put("nextOffset", offset + ops.size());
                out.put("scope", "Single-function high P-code observations; not interprocedural taint or alias proof");
            } else {
                String code = result.getDecompiledFunction().getC();
                int start = Math.min(offset, code.length()), end = Math.min(code.length(), start + 20000);
                out.put("decompiled", code.substring(start, end)); out.put("nextOffset", end);
                out.put("hasMore", end < code.length());
                List<Object> instructions = new ArrayList<>();
                InstructionIterator iter = currentProgram.getListing().getInstructions(function.getBody(), true);
                while (iter.hasNext() && instructions.size() < 64) {
                    Instruction instruction = iter.next();
                    instructions.add(row("address", hex(instruction.getAddress()), "instruction", instruction.toString()));
                }
                out.put("instructionPreview", instructions);
            }
            return out;
        } finally { iface.dispose(); }
    }
    private Address queryAddress(Address fallback) throws Exception {
        String value = text("address");
        if (value.isEmpty() && text("procedure").matches("0x[0-9a-fA-F]+")) value = text("procedure");
        if (value.isEmpty()) return fallback;
        return toAddr(value.replaceFirst("^0x", ""));
    }
    private Map<String, Object> disassembly(Address start) throws Exception {
        if (start == null) start = resolveFunction().getEntryPoint();
        MemoryBlock block = currentProgram.getMemory().getBlock(start);
        if (block == null || !block.isInitialized()) throw new IllegalArgumentException("Address is not in initialized program memory");
        int length = request.has("length") ? request.get("length").getAsInt() : 4096;
        if (length < 1 || length > 65536) throw new IllegalArgumentException("disassembly length must be 1..65536 bytes");
        Address end = start.add(Math.min((long)length - 1, block.getEnd().subtract(start)));
        List<Object> rows = new ArrayList<>(); int skipped = 0; boolean more = false;
        InstructionIterator iter = currentProgram.getListing().getInstructions(start, true);
        Address next = start;
        while (iter.hasNext()) {
            monitor.checkCancelled(); Instruction instruction = iter.next();
            if (instruction.getAddress().compareTo(end) > 0) break;
            if (skipped++ < offset) continue;
            if (rows.size() == PAGE) { more = true; next = instruction.getAddress(); break; }
            List<Object> refs = new ArrayList<>();
            for (Reference ref : instruction.getReferencesFrom()) {
                Symbol symbol = currentProgram.getSymbolTable().getPrimarySymbol(ref.getToAddress());
                refs.add(row("to", hex(ref.getToAddress()), "type", ref.getReferenceType().toString(),
                    "symbol", symbol == null ? null : symbol.getName()));
            }
            rows.add(row("address", hex(instruction.getAddress()), "instruction", instruction.toString(), "references", refs));
            next = instruction.getMaxAddress().add(1);
        }
        byte[] bytes = new byte[(int)Math.min(256L, end.subtract(start) + 1)];
        currentProgram.getMemory().getBytes(start, bytes);
        StringBuilder raw = new StringBuilder(); for (byte b : bytes) raw.append(String.format("%02x", b & 255));
        return row("address", hex(start), "endAddress", hex(end), "instructions", rows,
            "bytesHex", raw.toString(), "codeAvailable", !rows.isEmpty(), "nextAddress", hex(next),
            "nextOffset", offset + rows.size(), "hasMore", more,
            "scope", "Bounded static instruction window; undecoded bytes, indirect targets and other function regions remain unreviewed");
    }
    private Map<String, Object> recoverFunction() throws Exception {
        Address address = queryAddress(null);
        if (address == null || text("reason").trim().isEmpty()) throw new IllegalArgumentException("Recovery needs address and evidence-based reason");
        MemoryBlock block = currentProgram.getMemory().getBlock(address);
        if (block == null || !block.isInitialized() || !block.isExecute()) throw new IllegalArgumentException("Recovery seed must be inside an initialized executable block");
        Function containing = getFunctionContaining(address);
        if (containing != null) return row("function", functionRow(containing), "created", false,
            "reason", text("reason"), "scope", "Seed already belongs to a recovered function. Inspect bounded disassembly; no speculative splitting was performed.");
        disassemble(address);
        Function function = createFunction(address, null);
        if (function == null) throw new IllegalStateException("Unable to create a function at this seed; inspect instructions and processor context");
        return row("function", functionRow(function), "created", true, "reason", text("reason"),
            "scope", "Analyst-provided static function hypothesis in the task-private Ghidra database; original firmware bytes unchanged", "recommendedBackend", "ghidra");
    }
    private Map<String, Object> securityMap() throws Exception {
        List<Object> rows = new ArrayList<>(); int matched = 0; boolean more = false;
        String sinks = "(?i).*(memcpy|memmove|strcpy|strncpy|strcat|strncat|sprintf|snprintf|scanf|gets|alloca|malloc|realloc|free|system|popen|execve|execl|printf|syslog).*";
        String sources = "(?i).*(recv|read|accept|mqtt|mosquitto|http|cgi|gatt|l2cap|uart|parse|decode|inflate|upgrade|update|auth|login).*";
        String wifi = "(?i).*(ieee80211|wifi|wlan|wlc|rx_mgmt|rx_frame|assoc_req|probe_req|reassoc|defrag|reassembl).*";
        String web = "(?i).*(http|cgi|webs|url_decode|urldecode|multipart|chunked|content_length).*";
        SymbolIterator symbols = currentProgram.getSymbolTable().getAllSymbols(true);
        while (symbols.hasNext()) {
            monitor.checkCancelled(); Symbol symbol = symbols.next();
            String name = symbol.getName();
            if (!name.matches(sinks) && !name.matches(sources) && !name.matches(wifi) && !name.matches(web)) continue;
            ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(symbol.getAddress());
            while (refs.hasNext()) {
                Reference ref = refs.next();
                if (matched++ < offset) continue;
                if (rows.size() == PAGE) { more = true; break; }
                Function caller = getFunctionContaining(ref.getFromAddress());
                rows.add(row("symbol", name, "category", name.matches(sinks) ? "sink" : name.matches(wifi) ? "wifi_input" : name.matches(web) ? "http_input" : "entry",
                    "address", hex(ref.getFromAddress()), "target", hex(ref.getToAddress()),
                    "caller", caller == null ? "" : hex(caller.getEntryPoint()),
                    "function", caller == null ? null : functionRow(caller), "referenceType", ref.getReferenceType().toString()));
            }
            if (more) break;
        }
        return row("sites", rows, "functionCount", currentProgram.getFunctionManager().getFunctionCount(),
            "hasMore", more, "nextOffset", offset + rows.size(),
            "scope", "Symbol/reference candidates only. Stripped, inline and indirect paths require strings, disassembly and caller analysis; a match is not a vulnerability.");
    }
    private Map<String, Object> xrefs() throws Exception {
        Address address = toAddr(text("address").replaceFirst("^0x", ""));
        List<Object> rows = new ArrayList<>(); int seen = 0; boolean more = false;
        ReferenceIterator iter = currentProgram.getReferenceManager().getReferencesTo(address);
        while (iter.hasNext()) {
            monitor.checkCancelled(); Reference ref = iter.next();
            if (seen++ < offset) continue;
            if (rows.size() == PAGE) { more = true; break; }
            Function function = currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            rows.add(row("from", hex(ref.getFromAddress()), "to", hex(ref.getToAddress()),
                "type", ref.getReferenceType().toString(), "function", function == null ? null : functionRow(function)));
        }
        return row("references", rows, "direction", "incoming", "nextOffset", offset + rows.size(), "hasMore", more);
    }
    private Map<String, Object> strings() throws Exception {
        byte[] pattern = text("query").getBytes(StandardCharsets.UTF_8);
        if (pattern.length == 0) throw new IllegalArgumentException("search_strings needs a literal query");
        List<Object> rows = new ArrayList<>(); int seen = 0; boolean more = false;
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            if (!block.isInitialized()) continue;
            Address cursor = block.getStart();
            while (cursor.compareTo(block.getEnd()) <= 0) {
                monitor.checkCancelled();
                Address found = currentProgram.getMemory().findBytes(cursor, block.getEnd(), pattern, null, true, monitor);
                if (found == null) break;
                if (seen++ >= offset) {
                    if (rows.size() == PAGE) { more = true; break; }
                    rows.add(row("address", hex(found), "query", text("query"), "memoryBlock", block.getName()));
                }
                if (found.equals(block.getEnd())) break;
                cursor = found.add(1);
            }
            if (more) break;
        }
        return row("matches", rows, "nextOffset", offset + rows.size(), "hasMore", more,
                   "scope", "Literal UTF-8 byte matches in initialized mapped memory");
    }
    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) throw new IllegalArgumentException("request and response paths required");
        Map<String, Object> response;
        try {
            request = JsonParser.parseString(Files.readString(Path.of(args[0]))).getAsJsonObject();
            offset = request.has("offset") ? request.get("offset").getAsInt() : 0;
            if (offset < 0) throw new IllegalArgumentException("negative offset");
            String operation = text("operation");
            Map<String, Object> result;
            switch (operation) {
                case "list_procedures": result = functions(false); break;
                case "search_procedures": result = functions(true); break;
                case "analyze_function": result = decompile(false); break;
                case "trace_native_values": result = decompile(true); break;
                case "xrefs": result = xrefs(); break;
                case "search_strings": result = strings(); break;
                case "disassemble": result = disassembly(queryAddress(null)); break;
                case "recover_function": result = recoverFunction(); break;
                case "security_map": result = securityMap(); break;
                default: throw new IllegalArgumentException("unsupported static query");
            }
            response = row("status", Boolean.FALSE.equals(result.get("codeAvailable")) ? "failed" : "partial", "backend", "ghidra", "result", result,
                "language", currentProgram.getLanguageID().toString(),
                "compilerSpec", currentProgram.getCompilerSpec().getCompilerSpecID().toString(),
                "scope", "Static headless analysis; recovery completeness, indirect calls and runtime behavior are unverified");
        } catch (Exception error) {
            response = row("status", "failed", "backend", "ghidra", "error", error.toString());
        }
        Files.writeString(Path.of(args[1]), new GsonBuilder().disableHtmlEscaping().create().toJson(response));
    }
}
