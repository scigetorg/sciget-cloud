"""Start the driver inside its image and call it over gRPC. No mounts happen."""
import os
import subprocess
import sys
import time

import grpc

sys.path.insert(0, '/app')
import csi_pb2
import csi_pb2_grpc

SOCKET = '/tmp/csi.sock'
env = dict(os.environ, NODE_NAME='smoke-node', POOL_SERVER='192.0.2.1', HOME_NAMESPACE='jupyter',
           DRIVER_NAME='home-image.csi.neurodesk.org', CSI_ENDPOINT=f'unix://{SOCKET}')
driver = subprocess.Popen([sys.executable, '/app/driver.py'], env=env)
try:
    for _ in range(50):
        if os.path.exists(SOCKET):
            break
        time.sleep(0.1)
    channel = grpc.insecure_channel(f'unix://{SOCKET}')
    info = csi_pb2_grpc.IdentityStub(channel).GetPluginInfo(csi_pb2.GetPluginInfoRequest(), timeout=5)
    assert info.name == 'home-image.csi.neurodesk.org', info
    node = csi_pb2_grpc.NodeStub(channel)
    assert node.NodeGetInfo(csi_pb2.NodeGetInfoRequest(), timeout=5).node_id == 'smoke-node'
    caps = node.NodeGetCapabilities(csi_pb2.NodeGetCapabilitiesRequest(), timeout=5).capabilities
    assert any(c.rpc.type == csi_pb2.NodeServiceCapability.RPC.GET_VOLUME_STATS for c in caps), caps
    # A refused request must surface as a gRPC error, not as success.
    try:
        node.NodePublishVolume(csi_pb2.NodePublishVolumeRequest(
            volume_id='v', target_path='/etc/x', volume_context={'name': 'a', 'sizeGiB': '1'}), timeout=5)
    except grpc.RpcError as error:
        assert error.code() == grpc.StatusCode.INVALID_ARGUMENT, error
    else:
        raise AssertionError('publish outside the kubelet directory succeeded')
    print('smoke: ok')
finally:
    driver.terminate()
