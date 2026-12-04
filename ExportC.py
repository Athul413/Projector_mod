from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
from ghidra.program.util import DefinedDataIterator

TARGET_STRINGS = [
    "jb_main_page",
    "jb_event_handle",
    "ui_mainpage",
    "ui_subpage",
    "ui_fspage",
    "setup_screen_init",
    "create_setup",
    "hc_lvgl_init",
    "st7789v2_display_init",
    "fbdev_init",
]

out_path = getScriptArgs()[0]
monitor = ConsoleTaskMonitor()
fm = currentProgram.getFunctionManager()
ref_mgr = currentProgram.getReferenceManager()

decomp = DecompInterface()
decomp.openProgram(currentProgram)

target_funcs = set()
for data in DefinedDataIterator.definedStrings(currentProgram):
    val = str(data.getValue())
    if any(k in val for k in TARGET_STRINGS):
        for ref in ref_mgr.getReferencesTo(data.getAddress()):
            func = fm.getFunctionContaining(ref.getFromAddress())
            if func is not None:
                target_funcs.add(func)

expanded_funcs = set(target_funcs)
for func in target_funcs:
    for called in func.getCalledFunctions(monitor):
        expanded_funcs.add(called)

with open(out_path, "w") as f:
    f.write("/* D3101 Decompiled UI & Display Functions (Base: 0x80001000) */\n\n")
    for func in sorted(expanded_funcs, key=lambda x: x.getEntryPoint().getOffset()):
        res = decomp.decompileFunction(func, 60, monitor)
        if res and res.decompileCompleted():
            f.write("// Function: %s @ 0x%s (Size: %d bytes)\n" % (
                func.getName(), func.getEntryPoint(), func.getBody().getNumAddresses()
            ))
            f.write(res.getDecompiledFunction().getC() + "\n\n")
