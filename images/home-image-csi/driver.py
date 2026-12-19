"""CSI node driver that mounts one ext4 image file per home from an NFS pool.

Small-file work stays in the node's page cache and reaches NFS as a few large
writes. The driver runs every storage command in the host mount namespace, so
its mounts outlive a driver restart. See docs/home-nfs.md.
"""
import logging
import os
import re
import subprocess
import threading
from concurrent import futures

log = logging.getLogger('home-image-csi')

NAME_RE = re.compile(r'^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')
GIB = 2 ** 30
IMAGE_FILE = 'home.img'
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


def host_run(argv, check=True):
    """Run a command in the host mount and network namespaces.

    The NFS mount must leave from the node's own address: the server only
    admits nodes, and a mount keeps the network namespace it was made in.
    """
    try:
        result = subprocess.run(
            ['nsenter', '-t', '1', '-m', '-n', '--', *argv],
            capture_output=True,
            text=True,
            timeout=HOST_CMD_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        raise PublishError(
            'DEADLINE_EXCEEDED',
            f'{" ".join(argv)} timed out after {HOST_CMD_TIMEOUT_SECONDS}s',
        ) from exc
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
        self._locks = {}
        self._locks_guard = threading.Lock()

    def _lock(self, key):
        with self._locks_guard:
            return self._locks.setdefault(key, threading.Lock())

    def _mount_source(self, path):
        """Return 'fstype source' of the mount at exactly `path`, or None."""
        result = self.run(['findmnt', '-n', '-o', 'FSTYPE,SOURCE', '--mountpoint', path], check=False)
        return result.stdout.split() if result.returncode == 0 and result.stdout.strip() else None

    def _check_target(self, target):
        if not target.startswith(self.kubelet_dir) or '/../' in target + '/':
            raise PublishError('INVALID_ARGUMENT', f'target path {target!r} is outside {self.kubelet_dir}')

    def ensure_pool(self):
        with self._lock('pool'):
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


def serve(mounter, driver_name, node, endpoint):
    import grpc
    import csi_pb2
    import csi_pb2_grpc

    def guarded(fn, reply):
        def call(self, request, context):
            try:
                fn(request)
            except PublishError as error:
                log.error('%s', error)
                context.abort(getattr(grpc.StatusCode, error.code), str(error))
            return reply()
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
            return csi_pb2.NodeGetCapabilitiesResponse()

        NodePublishVolume = guarded(
            lambda request: mounter.publish(request.target_path, dict(request.volume_context)),
            lambda: csi_pb2.NodePublishVolumeResponse())
        NodeUnpublishVolume = guarded(
            lambda request: mounter.unpublish(request.target_path),
            lambda: csi_pb2.NodeUnpublishVolumeResponse())

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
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
    serve(mounter, env['DRIVER_NAME'], env['NODE_NAME'], env.get('CSI_ENDPOINT', 'unix:///csi/csi.sock'))


if __name__ == '__main__':
    main()
