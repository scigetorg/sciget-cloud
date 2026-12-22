"""CSI node driver that mounts one ext4 image file per home from an NFS pool.

Small-file work stays in the node's page cache and reaches NFS as a few large
writes. The driver runs every storage command in the host mount namespace, so
its mounts outlive a driver restart. See docs/home-nfs.md.
"""
from concurrent import futures
from contextlib import contextmanager
import logging
import os
import re
import subprocess
import threading

log = logging.getLogger('home-image-csi')

NAME_RE = re.compile(r'^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')
GIB = 2 ** 30
IMAGE_FILE = 'home.img'
RESTORE_MARKER = '.restore-in-progress'
# ext4 multi-mount protection makes a second node refuse the image while a
# first node has it mounted. Mounting one image twice would corrupt it.
MKFS = ['mkfs.ext4', '-q', '-F', '-O', 'mmp', '-m', '0', '-e', 'remount-ro']
MOUNT_OPTIONS = 'noatime,discard,nosuid,nodev'


class PublishError(Exception):
    """A request the driver refuses or cannot complete. `code` names a gRPC status."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


HOST_CMD_TIMEOUT_SECONDS = int(os.environ.get('HOST_CMD_TIMEOUT_SECONDS', '300'))
HOST_CMD_REAP_GRACE_SECONDS = 5


def host_run(argv, check=True):
    """Run a command in the host mount and network namespaces.

    The NFS mount must leave from the node's own address: the server only
    admits nodes, and a mount keeps the network namespace it was made in.
    """
    proc = subprocess.Popen(
        ['nsenter', '-t', '1', '-m', '-n', '--', *argv],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=HOST_CMD_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        proc.kill()
        try:
            proc.communicate(timeout=HOST_CMD_REAP_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            # A process blocked in Linux uninterruptible sleep (D state) on a
            # hard NFS mount cannot be reaped until the server returns. Reap it
            # asynchronously so this gRPC worker thread is not wedged forever.
            threading.Thread(target=proc.wait, daemon=True).start()
        raise PublishError(
            'DEADLINE_EXCEEDED',
            f'{" ".join(argv)} timed out after {HOST_CMD_TIMEOUT_SECONDS}s',
        ) from exc
    result = subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
    if check and result.returncode != 0:
        raise PublishError('INTERNAL', f'{" ".join(argv)}: {result.stderr.strip()[-400:]}')
    return result


class ImageMounter:
    def __init__(self, run, *, node, server, pool_dir, pool_options, namespace, kubelet_dir, owner, max_quota_gib=500):
        self.run = run
        self.node = node
        self.server = server
        self.pool_dir = pool_dir
        self.pool_options = pool_options
        self.namespace = namespace
        self.kubelet_dir = kubelet_dir.rstrip('/') + '/'
        self.owner = owner
        self.max_quota_gib = max_quota_gib
        # Dedicated lock for the shared NFS pool mount, kept strictly separate
        # from per-home locks so a home named "pool" cannot self-deadlock.
        self._pool_lock = threading.Lock()
        self._locks = {}
        self._locks_guard = threading.Lock()

    @contextmanager
    def _lock(self, key):
        with self._locks_guard:
            entry = self._locks.get(key)
            if entry is None:
                entry = [threading.Lock(), 0]
                self._locks[key] = entry
            entry[1] += 1
        entry[0].acquire()
        try:
            yield
        finally:
            entry[0].release()
            with self._locks_guard:
                entry[1] -= 1
                if entry[1] == 0:
                    self._locks.pop(key, None)

    def _mount_source(self, path):
        """Return 'fstype source' of the mount at exactly `path`, or None."""
        result = self.run(['findmnt', '-n', '-o', 'FSTYPE,SOURCE', '--mountpoint', path], check=False)
        return result.stdout.split() if result.returncode == 0 and result.stdout.strip() else None

    def _check_target(self, target):
        if not target.startswith(self.kubelet_dir) or '/../' in target + '/':
            raise PublishError('INVALID_ARGUMENT', f'target path {target!r} is outside {self.kubelet_dir}')

    def ensure_pool(self):
        with self._pool_lock:
            mount = self._mount_source(self.pool_dir)
            if mount is None:
                self.run(['mkdir', '-p', self.pool_dir])
                self.run(['mount', '-t', 'nfs', '-o', self.pool_options, f'{self.server}:/', self.pool_dir])
                mount = self._mount_source(self.pool_dir)
            # Creating an image on anything but the expected pool export would hand out an empty or wrong home.
            expected_prefix = f'{self.server}:'
            if mount is None or mount[0] != 'nfs4' or len(mount) < 2 or not mount[1].startswith(expected_prefix):
                raise PublishError('INTERNAL', f'{self.pool_dir} is not mounted from {expected_prefix}: {mount}')

    def _create_image(self, directory, image, size):
        """Format a new image under a private name, then link it into place.

        A hard link fails if the name exists, so two nodes cannot both win.
        """
        scratch = f'{directory}/.{IMAGE_FILE}.{self.node}'
        self.run(['rm', '-f', scratch])
        self.run(['truncate', '-s', str(size), scratch])
        self.run([*MKFS, '-E', f'root_owner={self.owner}', scratch])
        linked = self.run(['ln', scratch, image], check=False)
        self.run(['rm', '-f', scratch])
        if linked.returncode != 0 and self.run(['test', '-f', image], check=False).returncode != 0:
            raise PublishError('INTERNAL', f'could not create {image}: {linked.stderr.strip()}')
        log.info('created %s (%d bytes)', image, size)

    def publish(self, target, context):
        self._check_target(target)
        name = context.get('name', '')
        if not NAME_RE.fullmatch(name):
            raise PublishError('INVALID_ARGUMENT', f'invalid home name {name!r}')
        pod_namespace = context.get('csi.storage.k8s.io/pod.namespace')
        if pod_namespace != self.namespace:
            raise PublishError('PERMISSION_DENIED', f'pods in namespace {pod_namespace!r} may not mount homes')
        try:
            size_gib = int(context['sizeGiB'])
        except (KeyError, ValueError):
            raise PublishError('INVALID_ARGUMENT', 'sizeGiB must be a whole number') from None
        if size_gib <= 0:
            raise PublishError('INVALID_ARGUMENT', 'sizeGiB must be positive')
        if self.max_quota_gib and size_gib > self.max_quota_gib:
            raise PublishError('INVALID_ARGUMENT', f'sizeGiB {size_gib} exceeds maximum {self.max_quota_gib}')
        size = size_gib * GIB

        with self._lock(name):
            directory = f'{self.pool_dir}/{name}'
            image = f'{directory}/{IMAGE_FILE}'
            existing = self._mount_source(target)
            if existing:
                if existing[0] != 'ext4' or len(existing) < 2 or self._backing_file(existing[1]) != image:
                    raise PublishError('FAILED_PRECONDITION', f'target {target} already mounted from unexpected source {existing}')
                return
            self.ensure_pool()
            if self.run(['test', '-L', directory], check=False).returncode == 0:
                raise PublishError('FAILED_PRECONDITION', f'{directory} is a symbolic link')
            if self.run(['test', '-e', f'{directory}/{RESTORE_MARKER}'], check=False).returncode == 0:
                raise PublishError('FAILED_PRECONDITION', f'{name} is currently being restored; try again shortly')
            self.run(['mkdir', '-p', directory])
            if self.run(['test', '-L', image], check=False).returncode == 0:
                raise PublishError('FAILED_PRECONDITION', f'{image} is a symbolic link')
            if self.run(['test', '-f', image], check=False).returncode != 0:
                self._create_image(directory, image, size)
            current = int(self.run(['stat', '-c', '%s', image]).stdout)
            if size > current:
                self.run(['truncate', '-s', str(size), image])
                log.info('grew %s from %d to %d bytes', image, current, size)

            device = self.run(['losetup', '-j', image, '-n', '-O', 'NAME'], check=False).stdout.split()
            device = device[0] if device else self.run(
                ['losetup', '--find', '--show', '--direct-io=on', image]).stdout.strip()
            try:
                self.run(['losetup', '-c', device])
                if self.run(['test', '-e', f'{directory}/{RESTORE_MARKER}'], check=False).returncode == 0:
                    raise PublishError('FAILED_PRECONDITION', f'{name} is currently being restored; try again shortly')
                self.run(['mkdir', '-p', target])
                self.run(['mount', '-t', 'ext4', '-o', MOUNT_OPTIONS, device, target])
                # Loop device numbers are reused. Never hand a pod a device
                # that stopped backing this image while we were mounting it.
                if self._backing_file(device) != image:
                    self.run(['umount', target])
                    raise PublishError('ABORTED', f'{device} no longer backs {image}')
            except PublishError as error:
                self.run(['losetup', '-d', device], check=False)
                raise PublishError('FAILED_PRECONDITION', f'mount of {image} failed: {error}') from None
            # Runs on every mount, so a grow that failed earlier is retried.
            # It does nothing when the filesystem already fills the image.
            resized = self.run(['resize2fs', device], check=False)
            if resized.returncode != 0:
                log.warning('resize2fs %s failed: %s', device, resized.stderr.strip()[-300:])
            log.info('mounted %s at %s', image, target)

    def _backing_file(self, device):
        return self.run(['losetup', '-n', '-O', 'BACK-FILE', device], check=False).stdout.strip()

    def volume_stats(self, target):
        self._check_target(target)
        mount = self._mount_source(target)
        if not mount or mount[0] != 'ext4':
            raise PublishError('NOT_FOUND', f'{target} is not a mounted home volume')
        out = self.run(['stat', '-f', '-c', '%S %b %a %c %d', target]).stdout.split()
        if len(out) != 5:
            raise PublishError('INTERNAL', f'unexpected stat output for {target}: {out!r}')
        bsize, blocks, bavail, files, ffree = (int(v) for v in out)
        total_bytes = bsize * blocks
        avail_bytes = bsize * bavail
        used_bytes = max(0, total_bytes - avail_bytes)
        used_inodes = max(0, files - ffree)
        return {
            'bytes': (avail_bytes, total_bytes, used_bytes),
            'inodes': (ffree, files, used_inodes),
        }

    def unpublish(self, target):
        self._check_target(target)
        mount = self._mount_source(target)
        # Take the same lock as publish for this home, so a publish that
        # reuses the loop device cannot interleave with its detach.
        backing = self._backing_file(mount[1]) if (mount and len(mount) >= 2) else ''
        key = os.path.basename(os.path.dirname(backing)) or target
        with self._lock(key):
            mount = self._mount_source(target)
            if mount:
                if len(mount) < 2 or mount[0] != 'ext4' or not mount[1].startswith('/dev/loop'):
                    raise PublishError('FAILED_PRECONDITION', f'refusing to unmount unexpected source at {target}: {mount}')
                self.run(['umount', target])
                # Fails harmlessly when the same image is still mounted
                # for another pod or the device is already gone.
                self.run(['losetup', '-d', mount[1]], check=False)
                log.info('unmounted %s', target)
            self.run(['rmdir', target], check=False)


def serve(mounter, driver_name, node, endpoint, *, max_workers=16):
    import grpc
    import csi_pb2
    import csi_pb2_grpc

    def guarded(fn, reply):
        def call(self, request, context):
            try:
                result = fn(request)
            except PublishError as error:
                log.error('%s', error)
                context.abort(getattr(grpc.StatusCode, error.code), str(error))
            return reply(result)
        return call

    class Identity(csi_pb2_grpc.IdentityServicer):
        def GetPluginInfo(self, request, context):
            return csi_pb2.GetPluginInfoResponse(name=driver_name, vendor_version='1')

        def GetPluginCapabilities(self, request, context):
            return csi_pb2.GetPluginCapabilitiesResponse()

        def Probe(self, request, context):
            return csi_pb2.ProbeResponse()

    class Node(csi_pb2_grpc.NodeServicer):
        def NodeGetInfo(self, request, context):
            return csi_pb2.NodeGetInfoResponse(node_id=node)

        def NodeGetCapabilities(self, request, context):
            return csi_pb2.NodeGetCapabilitiesResponse(capabilities=[
                csi_pb2.NodeServiceCapability(
                    rpc=csi_pb2.NodeServiceCapability.RPC(
                        type=csi_pb2.NodeServiceCapability.RPC.GET_VOLUME_STATS
                    )
                )
            ])

        NodePublishVolume = guarded(
            lambda request: mounter.publish(request.target_path, dict(request.volume_context)),
            lambda _: csi_pb2.NodePublishVolumeResponse())
        NodeUnpublishVolume = guarded(
            lambda request: mounter.unpublish(request.target_path),
            lambda _: csi_pb2.NodeUnpublishVolumeResponse())
        NodeGetVolumeStats = guarded(
            lambda request: mounter.volume_stats(request.volume_path),
            lambda stats: csi_pb2.NodeGetVolumeStatsResponse(usage=[
                csi_pb2.VolumeUsage(
                    available=stats['bytes'][0],
                    total=stats['bytes'][1],
                    used=stats['bytes'][2],
                    unit=csi_pb2.VolumeUsage.BYTES,
                ),
                csi_pb2.VolumeUsage(
                    available=stats['inodes'][0],
                    total=stats['inodes'][1],
                    used=stats['inodes'][2],
                    unit=csi_pb2.VolumeUsage.INODES,
                ),
            ]))

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=max_workers))
    csi_pb2_grpc.add_IdentityServicer_to_server(Identity(), server)
    csi_pb2_grpc.add_NodeServicer_to_server(Node(), server)
    if endpoint.startswith('unix://') and os.path.exists(endpoint[len('unix://'):]):
        os.unlink(endpoint[len('unix://'):])
    server.add_insecure_port(endpoint)
    server.start()
    log.info('%s serving on %s for node %s', driver_name, endpoint, node)
    server.wait_for_termination()


def main():
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    env = os.environ
    mounter = ImageMounter(
        host_run,
        node=env['NODE_NAME'],
        server=env['POOL_SERVER'],
        pool_dir=env.get('POOL_DIR', '/var/lib/home-image/pool'),
        pool_options=env.get('POOL_MOUNT_OPTIONS', 'nfsvers=4.2,hard,noatime'),
        namespace=env['HOME_NAMESPACE'],
        kubelet_dir=env.get('KUBELET_DIR', '/var/lib/kubelet'),
        owner=env.get('HOME_OWNER', '1000:100'),
        max_quota_gib=int(env.get('MAX_QUOTA_GIB', '500')),
    )
    serve(
        mounter,
        env['DRIVER_NAME'],
        env['NODE_NAME'],
        env.get('CSI_ENDPOINT', 'unix:///csi/csi.sock'),
        max_workers=int(env.get('GRPC_MAX_WORKERS', '16')),
    )


if __name__ == '__main__':
    main()
