#!/usr/bin/env python3
"""Render-check the home-nfs chart and its app-of-apps wiring with helm."""

import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CLUSTER_IP = '10.43.0.49'
IMAGE = 'example.invalid/home-image-csi:test'
DRIVER = 'home-image.csi.neurodesk.org'
APPS_ARGS = ['-n', 'argo', '-f', 'config/config.yaml', '-f', 'config/org.yaml', '-f', 'config/server.yaml',
             '-f', 'config/alerts.yaml', '--set-string', 'jupyterToken=ci-template-token']


def helm_template(*args):
    out = subprocess.run(['helm', 'template', *args], cwd=ROOT, check=True, capture_output=True, text=True)
    return [doc for doc in yaml.safe_load_all(out.stdout) if doc]


def pick(docs, kind, name=None):
    found = [d for d in docs if d['kind'] == kind and name in (None, d['metadata']['name'])]
    assert len(found) == 1, f'expected one {kind} {name}, found {len(found)}'
    return found[0]


def check_chart():
    # Argo renders from Git, so a chart file that .gitignore hides breaks the sync.
    ignored = subprocess.run(['git', 'ls-files', '--others', '--ignored', '--exclude-standard', 'charts/home-nfs'],
                             cwd=ROOT, check=True, capture_output=True, text=True).stdout.split()
    assert not ignored, f'chart files ignored by git: {ignored}'
    docs = helm_template('home-nfs', 'charts/home-nfs', '-n', 'home-nfs', '--set', f'clusterIP={CLUSTER_IP}',
                         '--set', f'imageDriver.image={IMAGE}')
    service = pick(docs, 'Service')
    assert service['spec']['clusterIP'] == CLUSTER_IP
    assert [p['port'] for p in service['spec']['ports']] == [2049, 9100]

    # Notebook pods reach homes only through the image driver, never over NFS.
    assert not [d for d in docs if d['kind'] == 'PersistentVolume']
    csi = pick(docs, 'CSIDriver', DRIVER)
    assert csi['spec']['volumeLifecycleModes'] == ['Ephemeral'] and csi['spec']['podInfoOnMount'] is True
    assert csi['spec']['fsGroupPolicy'] == 'None'
    daemon = pick(docs, 'DaemonSet')['spec']['template']['spec']
    driver = daemon['containers'][0]
    env = {e['name']: e.get('value') for e in driver['env']}
    assert driver['image'] == IMAGE and daemon['hostPID'] is True
    assert env['POOL_SERVER'] == CLUSTER_IP and env['DRIVER_NAME'] == DRIVER and env['HOME_NAMESPACE'] == 'jupyter'
    assert 'nfsvers=4.2' in env['POOL_MOUNT_OPTIONS'] and 'nconnect=8' in env['POOL_MOUNT_OPTIONS']
    assert DRIVER in (ROOT / 'charts/jupyter/values.yaml').read_text()
    quota = yaml.safe_load(pick(docs, 'Secret')['stringData']['chart-config.yaml'])
    assert quota['config']['QuotaManager']['hard_quota'] == 51, 'the quota must leave room for a full 50G image'

    data = pick(docs, 'PersistentVolumeClaim', 'home-nfs-data')
    assert data['metadata']['annotations']['argocd.argoproj.io/sync-options'] == 'Prune=false,Delete=false'
    assert data['spec']['storageClassName'] == 'home-nfs-xfs'

    storage_class = pick(docs, 'StorageClass', 'home-nfs-xfs')
    assert storage_class['reclaimPolicy'] == 'Retain' and 'pquota' in storage_class['mountOptions']

    deployment = pick(docs, 'Deployment')
    assert deployment['spec']['strategy'] == {'type': 'Recreate'}
    pod = deployment['spec']['template']['spec']
    assert [c['name'] for c in pod['containers']] == [
        'nfs-server', 'enforce-xfs-quota', 'auto-xfs-resizer', 'metrics-exporter']

    policy = pick(docs, 'CiliumNetworkPolicy')
    ingress = policy['spec']['ingress']
    assert len(ingress) == 2
    assert ingress[0]['fromEntities'] == ['host', 'remote-node']
    assert ingress[0]['toPorts'][0]['ports'] == [{'port': '2049', 'protocol': 'TCP'}]
    assert ingress[1]['toPorts'][0]['ports'] == [{'port': '9100', 'protocol': 'TCP'}]
    assert 'egress' not in policy['spec']

    assert not [d for d in docs if d['kind'] == 'CronJob'], 'backups must be opt-in'
    check_backup()

    try:
        helm_template('home-nfs', 'charts/home-nfs')
    except subprocess.CalledProcessError:
        pass
    else:
        raise AssertionError('chart rendered without a clusterIP')


def check_backup():
    base = ['home-nfs', 'charts/home-nfs', '-n', 'home-nfs', '--set', f'clusterIP={CLUSTER_IP}',
            '--set', f'imageDriver.image={IMAGE}']
    docs = helm_template(*base, '--set', 'backup.enabled=true', '--set', 'backup.keep=3')
    claim = pick(docs, 'PersistentVolumeClaim', 'home-nfs-backup')
    assert claim['metadata']['annotations']['argocd.argoproj.io/sync-options'] == 'Prune=false,Delete=false'
    # The backup script needs reflinks, which this class's XFS provides.
    assert claim['spec']['storageClassName'] == 'home-nfs-xfs'
    cron = pick(docs, 'CronJob', 'home-nfs-backup')['spec']
    assert cron['concurrencyPolicy'] == 'Forbid'
    pod = cron['jobTemplate']['spec']['template']['spec']
    assert pod['containers'][0]['command'][-2:] == ['--keep=3', '--forget-after-days=14']
    claims = {v['persistentVolumeClaim']['claimName'] for v in pod['volumes'] if 'persistentVolumeClaim' in v}
    assert claims == {'home-nfs-data', 'home-nfs-backup'}, 'backups must land on their own volume'
    # Both volumes are ReadWriteOnce and the server holds the pool.
    affinity = pod['affinity']['podAffinity']['requiredDuringSchedulingIgnoredDuringExecution'][0]
    assert affinity['labelSelector']['matchLabels'] == {'app.kubernetes.io/name': 'home-nfs'}
    script = pick(docs, 'ConfigMap', 'home-nfs-backup')['data']['backup_homes.py']
    assert script == (ROOT / 'charts/home-nfs/files/backup_homes.py').read_text()
    # A change to the backup must never restart the NFS server under running homes.
    plain = helm_template(*base)
    assert pick(docs, 'Deployment') == pick(plain, 'Deployment')


def application(docs, name):
    return [d for d in docs if d['kind'] == 'Application' and d['metadata']['name'] == name]


def helm_values(app):
    sources = app['spec'].get('sources') or [app['spec']['source']]
    return next(yaml.safe_load(s['helm']['values']) for s in sources if 'helm' in s)


def check_apps():
    docs = helm_template('apps', 'charts/apps', *APPS_ARGS)
    app, = application(docs, 'home-nfs')
    values = helm_values(app)
    assert values['clusterIP'] == CLUSTER_IP and values['quotaGiB'] == 50 and values['size'] == '300Gi'
    assert values['imageDriver']['image'].startswith('ghcr.io/neurodesk/home-image-csi:')
    assert 'nconnect=8' in values['imageDriver']['mountOptions']
    assert values['backup']['enabled'] is True and values['backup']['keep'] == 2 and values['backup']['forgetAfterDays'] == 14

    config = yaml.safe_load((ROOT / 'config/config.yaml').read_text())['homeNfs']
    mirror = yaml.safe_load((ROOT / 'charts/apps/config/config.yaml').read_text())['homeNfs']
    assert config == mirror, 'charts/apps/config/config.yaml diverges from config/config.yaml'

    off = helm_template('apps', 'charts/apps', *APPS_ARGS, '--set', 'homeNfs.enabled=false')
    assert not application(off, 'home-nfs')

    pilot = helm_template('apps', 'charts/apps', *APPS_ARGS, '--set', 'homeNfs.allUsers=false', '--set', 'homeNfs.pilotUsers={alice}')
    jupyter_values = helm_values(application(pilot, 'jupyter')[0])
    assert jupyter_values['jupyterhub']['custom']['homeNfs'] == {
        'enabled': True, 'allUsers': False, 'quotaGiB': 50, 'pilotUsers': ['alice']}
    return jupyter_values


def check_jupyter(values):
    with tempfile.NamedTemporaryFile('w', suffix='.yaml') as handle:
        yaml.safe_dump(values, handle)
        handle.flush()
        subprocess.run(['helm', 'dep', 'up', 'charts/jupyter'], cwd=ROOT, check=True, capture_output=True)
        helm_template('jupyter', 'charts/jupyter', '-n', 'jupyter', '-f', handle.name)


if __name__ == '__main__':
    check_chart()
    print('home-nfs chart: ok')
    jupyter_values = check_apps()
    print('apps chart: ok')
    if '--skip-jupyter' not in sys.argv:
        check_jupyter(jupyter_values)
        print('jupyter chart: ok')
