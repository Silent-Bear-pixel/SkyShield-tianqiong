"""Task-private Ghidra Headless fallback for the common static query operations."""
import fcntl
import hashlib
import json
import os
from pathlib import Path

import program_image


def query(req, path, output, work, execute, model=None):
    launcher = Path(os.environ.get('GHIDRA_INSTALL_DIR', '/missing')) / 'support/analyzeHeadless'
    if not launcher.is_file():
        return {'status': 'unavailable', 'backend': 'ghidra', 'error': 'Ghidra Headless is not installed'}
    profile = model or program_image.riscv_elf_profile(path)
    script_dir = Path(__file__).parent / 'ghidra'
    script = script_dir / 'FirmwareQuery.java'
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024**2), b''):
            h.update(block)
    h.update(script.read_bytes())
    h.update((script_dir / 'FirmwareLoadModel.java').read_bytes())
    if model:
        settings = {k: model.get(k) for k in ('kind', 'languageId', 'compilerSpecId', 'baseAddress',
                    'entryPoint', 'memoryMap', 'contextRegisters', 'abi')}
        h.update(json.dumps(settings, sort_keys=True).encode())
    # The binary hash includes all conversion settings that affect the loader.
    project = work / '.private' / 'ghidra' / h.hexdigest()
    project.mkdir(parents=True, exist_ok=True, mode=0o700)
    request = output / 'ghidra-request.json'; response = output / 'ghidra-result.json'
    request.write_text(json.dumps(req, ensure_ascii=False))
    raw_model = model and model['kind'] == 'raw-analysis-model'
    receipt = output / 'load-model-applied.txt'
    marker = project / 'ready.json'
    with (project / '.platform-lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        restore = marker.is_file()
        # Ghidra rejects dotted path components. Keep persistence inside the
        # task-private directory while presenting a disposable non-dotted path.
        alias = Path('/tmp/firmware-ghidra-project')
        alias.symlink_to(project, target_is_directory=True)
        args = [str(launcher), str(alias), 'firmware']
        if restore:
            saved = json.loads(marker.read_text())
            args += ['-process', saved['programName'], '-noanalysis']
            if req['operation'] != 'recover_function':
                args += ['-readOnly']
        else:
            args += ['-import', str(path), '-overwrite', '-analysisTimeoutPerFile', '600', '-max-cpu', '2']
            if raw_model:
                args += ['-loader', 'BinaryLoader', '-loader-baseAddr', model['baseAddress'],
                         '-processor', model['languageId'], '-cspec', model['compilerSpecId']]
                model_file = output / 'ghidra-load-model.json'
                model_file.write_text(json.dumps(model, ensure_ascii=False))
                args += ['-preScript', 'FirmwareLoadModel.java', str(model_file), str(path), str(receipt)]
            elif profile:
                bits = '32' if profile['architecture'] == 'riscv32' else '64'
                # Pin the generic decoder; automatic RV32 selection can select
                # Andes. Record ABI-model limitations instead of changing ELF
                # declarations merely to pass REA's admission checks.
                variant = 'RV' + bits + 'I' if profile['abi'] in ('ilp32', 'lp64') else 'default'
                args += ['-processor', 'RISCV:LE:' + bits + ':' + variant, '-cspec', 'gcc']
        args += ['-scriptPath', str(script_dir), '-postScript', script.name, str(request), str(response),
                 '-log', str(output / 'ghidra.log'), '-scriptlog', str(output / 'ghidra-script.log')]
        env = dict(os.environ, HOME='/tmp/home', XDG_CACHE_HOME='/tmp/cache',
                   XDG_CONFIG_HOME='/tmp/config', XDG_DATA_HOME='/tmp/data',
                   JAVA_TOOL_OPTIONS='-Duser.home=/tmp/home')
        Path(env['HOME']).mkdir(exist_ok=True)
        engine = execute(args, timeout=1100, env=env)
        if not response.is_file() or engine.get('exitCode') != 0 or raw_model and not restore and not receipt.is_file():
            return {'status': 'failed', 'backend': 'ghidra', 'error': 'Ghidra did not produce a query result',
                    'diagnostic': engine, 'logPath': str((output / 'ghidra.log').relative_to(work))}
        if response.stat().st_size > 6 * 1024**2:
            return {'status': 'failed', 'backend': 'ghidra', 'error': 'query result too large; narrow the query'}
        result = json.loads(response.read_text())
        if result.get('status') in ('partial', 'complete') and not restore:
            marker.write_text(json.dumps({'programName': path.name}))
        result.update(resultPath=str(response.relative_to(work)), projectReused=restore,
                      logPath=str((output / 'ghidra.log').relative_to(work)))
        if profile and profile.get('abi') and profile['abi'] not in ('ilp32', 'lp64', 'ilp32d', 'lp64d'):
            result['callingConventionLimitations'] = ('The ELF preserves the selected ABI (' + profile['abi'] + '). '
                'Ghidra uses its generic floating-point compiler model; floating-point/aggregate argument '
                'recovery is not calibrated for this ABI and requires instruction-level review.')
        return result
