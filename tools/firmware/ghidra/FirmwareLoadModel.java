// Apply a declared static load model before Ghidra auto-analysis.
// @category SkyShield
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.MemoryBlock;
import com.google.gson.*;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.*;
import java.util.Map;

public class FirmwareLoadModel extends GhidraScript {
    private Address address(String value) { return toAddr(value.replaceFirst("^0x", "")); }
    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        JsonObject model = JsonParser.parseString(Files.readString(Path.of(args[0]))).getAsJsonObject();
        Path source = Path.of(args[1]);
        JsonArray regions = model.getAsJsonArray("memoryMap");
        for (int i = 0; i < regions.size(); i++) {
            JsonObject region = regions.get(i).getAsJsonObject();
            Address start = address(region.get("address").getAsString());
            long size = region.get("size").getAsLong();
            MemoryBlock block;
            if (i == 0) {
                block = currentProgram.getMemory().getBlock(start);
                if (block == null || !block.getStart().equals(start) || block.getSize() != size)
                    throw new IllegalStateException("Binary loader mapping differs from the selected load model");
            } else if (!region.has("offset") || region.get("offset").isJsonNull()) {
                block = currentProgram.getMemory().createUninitializedBlock("mapped" + i, start, size, false);
            } else {
                try (InputStream stream = Files.newInputStream(source)) {
                    stream.skipNBytes(region.get("offset").getAsLong());
                    block = currentProgram.getMemory().createInitializedBlock("mapped" + i, start, stream, size, monitor, false);
                }
            }
            String permissions = region.get("permissions").getAsString();
            block.setRead(permissions.contains("r")); block.setWrite(permissions.contains("w"));
            block.setExecute(permissions.contains("x"));
        }
        if (model.has("contextRegisters")) {
            for (Map.Entry<String, JsonElement> setting : model.getAsJsonObject("contextRegisters").entrySet()) {
                Register register = currentProgram.getRegister(setting.getKey());
                if (register == null || !register.isProcessorContext())
                    throw new IllegalArgumentException("Not a processor context register: " + setting.getKey());
                BigInteger value = new BigInteger(setting.getValue().getAsString().replaceFirst("^0x", ""), 16);
                if (value.bitLength() > register.getBitLength()) throw new IllegalArgumentException("Context value exceeds register width");
                currentProgram.getProgramContext().setValue(register, currentProgram.getMinAddress(), currentProgram.getMaxAddress(), value);
            }
        }
        Address entry = address(model.get("entryPoint").getAsString());
        currentProgram.getSymbolTable().addExternalEntryPoint(entry);
        disassemble(entry);
        if (getFunctionAt(entry) == null) createFunction(entry, "entry");
        // A separate receipt is required before the query backend accepts the
        // result: headless can otherwise continue after a pre-script error.
        Files.writeString(Path.of(args[2]), "load-model-applied");
    }
}
