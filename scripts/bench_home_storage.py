"""Alternating home-directory benchmark. One JSON line per (run, target, test).

Run inside a pod that mounts a Cinder home at /cinder and an NFS home at /nfs,
with fio, git, a wheel directory at /scratch/wheels, /scratch/req.txt and a
bare repository at /scratch/src.git. Set BENCH_TARGETS to a JSON object of
name to directory to compare other mounts. See docs/home-nfs.md.
"""
import json, os, shutil, subprocess, sys, time

TARGETS = json.loads(os.environ.get('BENCH_TARGETS', '{"cinder": "/cinder/bench", "nfs": "/nfs"}'))
RUNS = int(sys.argv[1]) if len(sys.argv) > 1 else 5
WHEELS = '/scratch/wheels'
OUT = open('/scratch/results.jsonl', 'a')


def emit(run, target, test, **kv):
    OUT.write(json.dumps(dict(run=run, target=target, test=test, **kv)) + '\n')
    OUT.flush()
    print(run, target, test, kv, flush=True)


def fio(run, target, d, name, *args):
    cmd = ['fio', '--name', name, '--directory', d, '--output-format=json', '--group_reporting', *args]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        emit(run, target, name, error=p.stderr[-300:])
        return
    j = json.loads(p.stdout)['jobs'][0]
    out = {'errors': j['error']}
    for rw in ('read', 'write'):
        if j[rw]['io_bytes']:
            out[rw + '_MiBps'] = round(j[rw]['bw_bytes'] / 2**20, 1)
            out[rw + '_iops'] = round(j[rw]['iops'])
            out[rw + '_bytes'] = j[rw]['io_bytes']
            out[rw + '_p50_ms'] = round(j[rw]['clat_ns']['percentile']['50.000000'] / 1e6, 2)
            out[rw + '_p99_ms'] = round(j[rw]['clat_ns']['percentile']['99.000000'] / 1e6, 2)
    if j.get('sync', {}).get('total_ios'):
        out['fsync_p50_ms'] = round(j['sync']['lat_ns']['percentile']['50.000000'] / 1e6, 2)
        out['fsync_p99_ms'] = round(j['sync']['lat_ns']['percentile']['99.000000'] / 1e6, 2)
    emit(run, target, name, **out)


def timed(run, target, test, fn):
    t = time.monotonic()
    extra = fn() or {}
    emit(run, target, test, seconds=round(time.monotonic() - t, 2), **extra)


def sh(cmd, **kw):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, cwd='/', **kw)
    if p.returncode != 0:
        raise RuntimeError(f'{cmd}: {p.stderr[-400:]}')
    return p.stdout


def evict(root):
    n = 0
    for dp, _, fs in os.walk(root):
        for f in fs:
            try:
                fd = os.open(os.path.join(dp, f), os.O_RDONLY)
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
                os.close(fd)
                n += 1
            except OSError:
                pass
    return n


def read_tree(root):
    files = nbytes = 0
    for dp, _, fs in os.walk(root):
        for f in fs:
            p = os.path.join(dp, f)
            if os.path.islink(p):
                continue
            with open(p, 'rb') as h:
                nbytes += len(h.read())
            files += 1
    return {'files': files, 'MiB': round(nbytes / 2**20)}


def one(run, target, base):
    d = os.path.join(base, 'work')
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    fio(run, target, d, 'seq_write_1g', '--rw=write', '--bs=1M', '--size=1G', '--end_fsync=1', '--direct=1')
    fio(run, target, d, 'seq_read_1g', '--filename=seq_write_1g.0.0', '--rw=read', '--bs=1M', '--size=1G', '--direct=1')
    os.remove(os.path.join(d, 'seq_write_1g.0.0'))
    fio(run, target, d, 'rand_rw_4k', '--rw=randrw', '--rwmixread=70', '--bs=4k', '--size=512M', '--direct=1',
        '--ioengine=libaio', '--iodepth=16', '--runtime=20', '--time_based')
    fio(run, target, d, 'fsync_4k', '--rw=write', '--bs=4k', '--size=64M', '--fsync=1', '--runtime=15', '--time_based')
    for f in os.listdir(d):
        os.remove(os.path.join(d, f))

    venv = os.path.join(d, 'venv')
    timed(run, target, 'venv_create', lambda: sh(f'python -m venv {venv}') and None)

    def install():
        sh(f'{venv}/bin/pip install -q --no-index --no-compile --find-links {WHEELS} -r /scratch/req.txt')
        sh('sync -f ' + venv)
        n = int(sh(f'find {venv} | wc -l'))
        return {'entries': n}
    timed(run, target, 'pip_install', install)
    timed(run, target, 'du_tree_warm', lambda: {'out': sh(f'du -sm {venv}').split()[0] + 'MiB'})
    evicted = evict(venv)
    timed(run, target, 'read_tree_evicted', lambda: dict(read_tree(venv), evicted=evicted))
    evict(venv)
    timed(run, target, 'python_import', lambda: sh(
        f'{venv}/bin/python -c "import numpy, pandas, scipy.stats, matplotlib.pyplot, sklearn, nibabel"') and None)

    repo = os.path.join(d, 'repo')
    timed(run, target, 'git_clone_local', lambda: sh(f'git clone -q /scratch/src.git {repo}') and
          {'files': int(sh(f'git -C {repo} ls-files | wc -l'))})
    timed(run, target, 'git_status', lambda: sh(f'git -C {repo} status --short') and None)
    timed(run, target, 'rm_tree', lambda: shutil.rmtree(d))


for run in range(1, RUNS + 1):
    # Rotate the starting target so no target always runs first or last.
    order = list(TARGETS.items())
    k = (run - 1) % len(order)
    order = order[k:] + order[:k]
    if run % 2 == 0:
        order.reverse()
    for target, base in order:
        try:
            one(run, target, base)
        except Exception as e:  # keep the other side's runs
            emit(run, target, 'ABORTED', error=str(e)[-400:])
print('DONE', flush=True)
