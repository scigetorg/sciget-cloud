# Recovery and retention

## Restart and key errors

Controller or node-plugin restarts do not erase volume records or kernel mappings.
Retries verify the existing device, LUKS UUID, passphrase, mapper, and mounts.
Helper container restarts reuse the attachment and exported device. A missing
active helper pod is treated as a storage fault: CryptBridge requires node cleanup
before replacing its identity.

If an incorrect or missing Secret blocks staging, restore the original `passphrase`
bytes. Kubernetes retries the operation. CryptBridge never treats an unlock error
as permission to format. An interrupted format with a matching, readable header
can resume. If initialization was started but no valid header remains, the volume
stays blocked for operator inspection. Do not clear initialization markers on a
volume that may contain data.

## Node loss

Automatic forced transfer is intentionally unavailable in v0.1. A node that is
unreachable may still be running its workload and writing storage.

1. Fence the old node using your infrastructure's power or storage isolation
   mechanism. Confirm that it cannot write to the backing volume.
2. Record the affected CryptVolume, its attachment generation, backing PVC/PV,
   and helper identity. Back up the CryptVolume and its Secret.
3. Complete the base CSI driver's documented recovery/detach procedure and
   Kubernetes node-recovery procedure. Confirm the old helper and backing
   VolumeAttachment are gone. Removing stale objects is safe only after fencing.
4. With workload consumers stopped and fencing confirmed, clear `status.stage`
   and `status.path` on that specific CryptVolume. Let the normal outer
   ControllerUnpublish retry clear attachment ownership. Do not clear node or
   generation fields while an old attachment may still exist.
5. Allow the workload to start on an eligible node. Verify data before ending the
   incident, and keep the old node fenced until it has been cleaned and rebooted.

This procedure requires backend-specific operational knowledge. Destructive node-loss and infrastructure fencing require a dedicated test environment.
Orderly cross-node reattachment is covered by the integration suite.
Node-local LVM volumes remain restricted to their backing node after fencing.
Recover that node or follow the backend's data-recovery procedure; fencing alone
does not make a local volume accessible on another node. The cross-node checks
exercise the Longhorn backend.

## Retain and Delete

An outer PV with `Retain` keeps its CryptVolume and backing PVC because Kubernetes
does not call `DeleteVolume`. Keep the driver namespace and encryption key. Retained
outer PVs can be rebound using normal Kubernetes administration while their
CryptVolume still exists; importing an arbitrary backing PVC is unsupported.

With outer `Delete`, CryptBridge deletes the backing PVC after attachment cleanup.
If its base PV also uses `Delete`, it waits for that PV to disappear. A base PV with
`Retain` keeps its ciphertext according to the base driver's policy, while the
CryptVolume is removed. Preserve the volume record and key beforehand if manual
recovery of such retained ciphertext will be needed.

Never attach the backing PVC directly to an application: it contains LUKS metadata
and ciphertext. Back up LUKS headers only through an operator-controlled process;
header backups and their keyslots are sensitive recovery artifacts.
