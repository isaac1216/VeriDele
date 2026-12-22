"""Build the official sources and the timing shim together. Record the system libraries separately."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess

R = Path(__file__).resolve().parents[3]
B = R / '.local/capagent'
manifest = Path(__file__).resolve().parents[1] / 'upstream.sha256'
out = R / '.local/build/capagent'
out.mkdir(parents=True, exist_ok=True)
subprocess.run(['sha256sum', '-c', '--quiet', str(manifest)], cwd=R, check=True)


def output(*args):
    return subprocess.check_output(args, text=True).strip()


flags = ['-O3', '-march=native', '-flto', '-shared', '-fPIC']
binary = out / 'libcapagent.so'
cmd = ['gcc', *flags, '-I' + str(B / 'include'), str(Path(__file__).with_name('capagent_bench_ffi.c'))]
cmd += [str(R / line.split('  ', 1)[1]) for line in manifest.read_text().splitlines() if line.endswith('.c')]
cmd += shlex.split(output('pkg-config', '--cflags', '--libs', 'libcjson', 'openssl'))
cmd += ['-o', str(binary)]
subprocess.run(cmd, check=True)
print(shlex.join(cmd))
if os.environ.get('VD_COMPILE_LOG'):
    libs = {}
    for line in output('ldd', str(binary)).splitlines():
        if '=>' in line and line.strip().startswith(('libcrypto.', 'libcjson.', 'libssl.')):
            path = Path(line.split('=>')[1].split()[0]).resolve()
            libs[path.name] = dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    record = dict(argv=cmd, cwd=os.getcwd(), gcc=output('gcc', '--version').splitlines()[0],
                  target=output('gcc', '-O3', '-march=native', '-flto', '-Q', '--help=target'),
                  openssl=output('openssl', 'version', '-a'), dynamic_libraries=libs)
    (Path(os.environ['VD_COMPILE_LOG']) / 'capagent.json').write_text(json.dumps(record, indent=2) + '\n')
