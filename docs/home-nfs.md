# Home NFS pilot

This pilot keeps selected users' homes as disk image files on one NFS server
that runs inside the cluster. A node driver mounts each image for its pod.
Every other user keeps a dedicated Cinder volume.

## Why

Each JupyterHub home is a fixed 50Gi Cinder volume. A measured home used 2.0G
of 49G, and OpenStack limits how many volumes one node can attach. The pilot
replaces the per-user volumes with one shared pool. Each home is a sparse 50G
image, so unused space costs nothing.

Homes are images, not plain NFS directories, because plain NFS was 9x slower
than Cinder for `pip install` and 30x slower for deletes here. An image keeps
small-file work in the node's memory. See "Measured performance" below.

## Backups

Every night at 02:00 Brisbane time the CronJob `home-nfs-backup` copies every
home image to a second Cinder volume, the `home-nfs-backup` PVC. It keeps the
two newest versions of each home.

- **Snapshot.** The job clones each image with an XFS reflink. The clone is
  instant and frozen, even while the home is mounted.
- **Sync.** It copies the previous version on the backup volume, also as a
  reflink, and writes only the blocks that differ. Two versions of an
  unchanged home therefore use the space of one.
- **Check.** `e2fsck` replays the journal of the new version and checks it. A
  version that fails the check is discarded, and the older versions stay.
- **Rotate.** Only then does the job delete versions beyond `backup.keep`.

Limits to know:

- A version holds what a power cut at backup time would leave. A file that
  was being written at that moment can be incomplete or end in zero bytes.
- Both volumes are Cinder volumes in the same availability zone. The backup
  protects against a lost or corrupted pool volume and against user mistakes,
  not against the loss of the zone.
- A manual run also creates a version and rotates out the oldest one.
- When a home leaves the pool, its backups stay for `backup.forgetAfterDays`
  (14) days after its last backup, then the nightly job deletes them,
  `pre-restore-*` copies included. The wait is the only protection for a home
  deleted by mistake, so restore within it. A home that returns in time keeps
  its backups. Nothing is forgotten while the pool holds no homes at all.
- The job reads every image in full. Measured here: about one minute per home
  of 2G, of which 12 s is the `e2fsck` wait for multi-mount protection.

Alert `HomeNfsBackupStale` fires when no run has succeeded for 36 hours. A run
fails when any single home fails; its log names the home. Read it with
`kubectl -n home-nfs logs job/<newest home-nfs-backup job>`.

Run a backup now:

```bash
kubectl -n home-nfs create job backup-manual-$(date +%s) --from=cronjob/home-nfs-backup
```

### Restore a home

```bash
scripts/restore_home_backup.sh --list                # every home, versions and sizes
scripts/restore_home_backup.sh --list <home>
scripts/restore_home_backup.sh <home> [<version>]    # newest version when left out
```

`<home>` is the directory name in the pool. Stop the user's server first; the
script refuses while a pod has the home mounted. The user must not start a
server until the script reports success.

The restore first copies the current image to
`/backup/<home>/pre-restore-<time>/`, then replaces it with the chosen version.
Rotation never deletes `pre-restore-*` directories. Delete them by hand once
the user confirms the restore. If the Job fails after it removed the image,
rerun the script; the replaced image is still in `pre-restore-*`.

Settings live under `homeNfs.backup` in `config/config.yaml`: `enabled`, `size`
(raise to grow, never lower), `schedule`, `timeZone`, `keep` and
`forgetAfterDays`. Never delete
the `home-nfs-backup` PVC or its PV. The backup volume must stay on
StorageClass `home-nfs-xfs`, because the job needs reflinks.

## How it works

- Argo app `home-nfs` (`charts/home-nfs`, namespace `home-nfs`) runs one
  Deployment with four containers: NFS Ganesha, the XFS quota enforcer, an XFS
  auto-resizer and a Prometheus filesystem exporter. The images and the quota
  config file come from the 2i2c `jupyterhub-home-nfs` chart v1.2.0.
- The data volume is the PVC `home-nfs-data` in StorageClass `home-nfs-xfs`.
  Cinder CSI creates an XFS volume with `pquota`. The class and the PVC are
  annotated `Prune=false,Delete=false`. The class reclaim policy is `Retain`.
- The Service `home-nfs` has the fixed ClusterIP from `homeNfs.clusterIP`,
  because node DNS cannot resolve Service names.
- `CiliumNetworkPolicy` `home-nfs-ingress` admits only the `host` and
  `remote-node` entities on TCP 2049 and Prometheus on TCP 9100. Plain
  `ipBlock` rules never match node traffic under this Cilium routing mode.
- The DaemonSet `home-image-csi` runs the CSI node driver
  `home-image.csi.neurodesk.org` on every worker node. Its source is
  `images/home-image-csi`. It runs storage commands in the host mount and
  network namespaces, so mounts survive a driver restart and NFS traffic
  leaves from the node address that the policy admits.
- Each home is the file `<name>/home.img` in the pool: a sparse ext4 image.
  `<name>` is the user's PVC name without `claim-`, for example
  `alice-example-org---12345678`.
- For a pilot user the Hub replaces the home volume of the notebook pod with
  an inline CSI volume that names the image and its size. It also stops
  creating a new Cinder claim for that user. A spawn fails if the name cannot
  be derived.
- When the pod starts, the driver mounts the pool on the node with NFS 4.2,
  creates and formats the image if it is missing, attaches it as a loop
  device with direct I/O and mounts it into the pod with `discard`. Deleted
  space returns to the pool.
- Notebook pods never see the NFS export. The driver refuses pods outside the
  `jupyter` namespace.
- Images carry ext4 multi-mount protection. A second node refuses to mount an
  image while another node has it mounted, because two mounts would corrupt
  it. The refusal takes about 20 seconds. A user can therefore run one server
  per home at a time.
- The image size is the user's quota, and `df` in the notebook shows it. The
  server-side XFS project quota per directory is one GiB larger, so a full
  image never hits it.

## Configuration

`config/config.yaml` and `charts/apps/config/config.yaml` are the same file.

```yaml
homeNfs:
  enabled: true
  allUsers: true
  size: 300Gi
  quotaGiB: 50
  mountOptions: nfsvers=4.2,hard,noatime,nconnect=8
  imageDriverImage: ghcr.io/neurodesk/home-image-csi:<commit>
  clusterIP: 10.43.0.49
  pilotUsers: []
```

- `enabled` creates the `home-nfs` Application and lets the Hub honour
  `allUsers` / `pilotUsers`.
- `allUsers` switches every Hub user onto a home image and stops creating new
  Cinder claims. Migrate any existing Cinder homes with
  `scripts/migrate_home_to_nfs.sh` before enabling it.
- `size` is the pool volume size.
- `quotaGiB` is the size of each home image. Raise it to grow every image at
  its next mount. The driver never shrinks an image.
- `mountOptions` sets the NFS pool mount options in `home-image-csi` (default
  `nfsvers=4.2,hard,noatime,nconnect=8` so multiple loop-mounted homes on one
  worker node do not serialize on a single TCP connection).
- `imageDriverImage` is the driver image.
  `.github/workflows/home-image-csi-image.yml` builds it on every change under
  `images/home-image-csi` and tags it with the commit. The GHCR package must
  be public, because the cluster has no pull secret.
- `clusterIP` must be an unused address in the Service CIDR. Do not change it
  while any home is mounted.
- `pilotUsers` lists Hub usernames when `allUsers` is `false`. Only these users
  mount a home image.
- Optional keys: `nodeSelector` (default
  `capi.stackhpc.com/node-group: default-worker`) and `quotaOverrides` (a map
  of directory name to GiB). An override only changes the server-side quota,
  not the image size. Never set one below `quotaGiB` plus one.

## Grow the pool

Raise `homeNfs.size` and push. Cinder CSI expands the volume online. The
`auto-xfs-resizer` container runs `xfs_growfs` every five minutes. Never lower
the size. The `HomeNfsPoolLowSpace` alert fires when less than 15% is free for
15 minutes.

Images are sparse, so the pool is overcommitted on purpose. If the pool fills,
writes inside every image fail and ext4 remounts those homes read-only. Treat
`HomeNfsPoolLowSpace` as urgent and grow the pool.

## Add a pilot user

1. Ask the user to stop their server, or stop it from the Hub admin page.
2. Run the migration against the cluster. Check the output of
   `kubectl config current-context` first.

   ```bash
   scripts/migrate_home_to_nfs.sh --dry-run claim-<slug>   # print the Job only
   scripts/migrate_home_to_nfs.sh claim-<slug>
   ```

   The script refuses to run if a pod uses the old claim. Its Job mounts the
   old claim read-only and the home image through the driver, which creates
   the image. It copies with `rsync -aH --omit-link-times --numeric-ids`, then
   verifies with a checksum dry run. ACLs, extended attributes and symlink
   timestamps are not copied. After a verified copy it writes
   `.home-nfs-migrated` into the new home and refuses to copy again while that
   file exists, so a rerun cannot overwrite newer data. It deletes nothing.
   Delete a failed Job yourself before a retry.

   A home from the first pilot keeps its files directly in the pool directory.
   Copy it with `scripts/migrate_home_to_nfs.sh --from-pool <slug>`. The old
   files stay next to `home.img`; delete them by hand once the user confirms
   the new home.
3. Add the Hub username to `homeNfs.pilotUsers` and push.
4. Confirm in Argo CD that `jupyter` is Synced and Healthy, then ask the user to
   start their server.

## Roll back

Remove the username from `pilotUsers` and push. The next start mounts the old
Cinder claim again. Data written to the image after cutover is not copied
back. Copy it by hand first if the user needs it.

## Inspect or repair an image

Stop the user's server first. On a worker node, as root:

```bash
dev=$(losetup --find --show --direct-io=on /var/lib/home-image/pool/<name>/home.img)
e2fsck -f "$dev"      # refuses while another node has the image mounted
losetup -d "$dev"
```

After a node dies with a home mounted, the next mount waits about 20 to 40
seconds for the multi-mount check and replays the ext4 journal.

## Gates before widening the pilot

Run these with one pilot user. Every gate must pass.

**(a) Isolation.** A notebook-labelled pod must not reach the server, on the
same node and on another node.

```bash
SERVER_IP=$(kubectl -n home-nfs get pod -l app.kubernetes.io/name=home-nfs -o jsonpath='{.items[0].status.podIP}')
SERVER_NODE=$(kubectl -n home-nfs get pod -l app.kubernetes.io/name=home-nfs -o jsonpath='{.items[0].spec.nodeName}')
OTHER_NODE=$(kubectl get nodes -o name | sed 's|node/||' | grep -vx "$SERVER_NODE" | head -1)
for NODE in "$SERVER_NODE" "$OTHER_NODE"; do
  for TARGET in 10.43.0.49 "$SERVER_IP"; do
    kubectl -n jupyter run nfs-probe --rm -i --restart=Never --image=busybox:1.37 \
      --labels=app=jupyterhub,component=singleuser-server \
      --overrides="{\"spec\":{\"nodeName\":\"$NODE\"}}" \
      -- nc -zvw3 "$TARGET" 2049 && echo "FAIL: reached $TARGET from $NODE"
  done
done
```

Every connection must time out. A pod in another namespace that requests a
home image must stay in `ContainerCreating` with `PermissionDenied`.

**(b) Restart rehearsal.** With a writer running in a mounted home, run
`kubectl -n home-nfs rollout restart deploy/home-nfs`, then
`kubectl -n home-nfs rollout restart ds/home-image-csi`. Writes must stall and
resume without errors, and the home must stay read-write.

**(c) Restore.** Back up a home while a pod writes to it, change it, restore
the older version with `scripts/restore_home_backup.sh` and mount it. Passed on
2026-11-26: the restored home held the older content, mounted read-write, and
the replaced image was saved as `pre-restore-*`.

**(d) Single mount.** While a pod has a home mounted, start a second pod with
the same image on another node. It must stay in `ContainerCreating`. After the
first pod is deleted, the second must start and see the first pod's files.

**(e) Real workload.** In the pilot notebook run `conda create -n nfs-gate
python=3.12 -y` and an Apptainer container from CVMFS. Both must finish without
errors.

Gates (a), (b) and (d) passed on 2026-11-20 with a test image, as did growing
an image from 5G to 8G with its data intact. The server restart stalled writes
for 132 seconds with no error and no lost line. Gates (c) and (e) are open.

## Operations notes

- Never delete the PVC `home-nfs-data`, its PV, or StorageClass `home-nfs-xfs`.
  They hold every pilot home.
- The Deployment uses `Recreate` because the volume is ReadWriteOnce. Notebooks
  stall during a server restart and resume afterwards.
- The server pod lives on `default-worker` with the Hub. Check node memory
  before widening the pilot.
- Automatic home resize and `PodFSFull` watch Cinder claims only. A migrated
  user's old claim stays in place and is unused. Per-user usage is visible
  with `xfs_quota -x -c 'report -p -h' /export` in the `enforce-xfs-quota`
  container.
- A driver image change rolls the DaemonSet. Mounted homes are not affected.

## Measured performance

Measured on 2026-11-19 with `scripts/bench_home_storage.py`. One pod on the
`app-worker` node (4 CPU limit) mounted a fresh 50Gi Cinder `standard` home and
the NFS home. Five alternating runs per side, zero errors. Values are medians
with the range in brackets.

| Test | Cinder | NFS | NFS vs Cinder |
| --- | --- | --- | --- |
| Sequential write, 1 GiB | 134 MiB/s [128-136] | 65 MiB/s [64-67] | 0.48x |
| Sequential read, 1 GiB | 27 MiB/s [25-32] | 46 MiB/s [42-150] | no reliable difference |
| Random 4k read IOPS | 20503 [14471-20871] | 6009 [4692-6124] | 0.29x |
| Random 4k write IOPS | 8806 [6218-8964] | 2569 [2006-2621] | 0.29x |
| 4k write with fsync, IOPS | 698 [500-706] | 572 [552-598] | 0.82x |
| Create venv | 3.1 s [3.0-3.1] | 7.3 s [7.2-7.6] | 2.4x slower |
| pip install, 21819 entries | 8.3 s [8.1-8.4] | 75 s [74-77] | 9x slower |
| Walk the tree, warm | 0.13 s | 1.5 s | 11x slower |
| Read the tree, cache evicted | 58 s [38-70] | 32 s [32-62] | ranges overlap |
| Import numpy, pandas, scipy, sklearn | 18 s [15-24] | 16 s [15-18] | ranges overlap |
| git clone, 2176 files | 0.5 s | 24 s [24-24] | 47x slower |
| git status | 0.17 s | 0.48 s | 2.8x slower |
| Delete the tree | 0.84 s | 29 s [29-29] | 34x slower |

Creating and deleting many small files is much slower on NFS. Each create or
delete is a synchronous round trip to the server, about 1.3 to 3.4 ms per
file here. The server was not CPU bound: Ganesha peaked near 1.1 of 4 cores.
NFS reads were partly served from the server's memory, because the benchmark
had just written the data. Expect cold reads to follow the Cinder read rate.

The NFS side ran with the deployed settings.

### Tuning comparison

Measured on 2026-11-20 on a throwaway server in its own namespace, with its
own 50Gi `home-nfs-xfs` volume on the `default-worker` node. One client pod on
the `app-worker` node mounted all variants. Three rotating runs per variant,
zero I/O errors. Values are medians with the range in brackets. `git status`
and the delete were timed once per NFS variant.

- Ganesha 4.1: the deployed settings.
- Ganesha 4.2: `nfsvers=4.2,nconnect=8`.
- Kernel sync: kernel `nfsd`, `sync` export, `nfsvers=4.2,nconnect=8`.
- Kernel async: the same with an `async` export.

| Test | Cinder | Ganesha 4.1 | Ganesha 4.2 | Kernel sync | Kernel async |
| --- | --- | --- | --- | --- | --- |
| Sequential write, MiB/s | 131 [94-133] | 65 [59-65] | 65 [64-65] | 65 [65-67] | 142 [138-144] |
| Sequential read, MiB/s | 25 [25-41] | 55 [52-62] | 48 [46-48] | 24 [13-79] | 29 [26-31] |
| Random 4k read IOPS | 17943 [14032-18071] | 5392 [3876-5879] | 5716 [5167-5948] | 6192 [4761-6975] | 10138 [10128-10691] |
| Random 4k write IOPS | 7715 [6028-7767] | 2308 [1652-2512] | 2444 [2205-2542] | 2650 [2035-2987] | 4356 [4351-4598] |
| 4k write with fsync, IOPS | 654 [580-657] | 537 [508-585] | 652 [586-666] | 714 [704-727] | 2356 [2312-2387] |
| Create venv, s | 2.2 | 6.7 [6.6-6.9] | 6.9 [6.8-7.1] | 6.9 [6.7-6.9] | 4.9 [4.9-5.0] |
| pip install, 21819 entries, s | 7.9 [7.8-8.0] | 78 [76-80] | 82 [80-82] | 78 [77-79] | 43 [43-43] |
| Walk the tree, warm, s | 0.13 | 1.6 | 1.7 | 2.9 | 2.9 |
| Read the tree, cache evicted, s | 59 [50-70] | 33 [33-34] | 35 [35-69] | 28 [28-28] | 30 [30-30] |
| Import the scientific stack, s | 20 [18-23] | 16 [15-16] | 16 [15-21] | 16 [16-17] | 12 [12-13] |
| git clone, 2176 files, s | 0.5 | 26 [25-26] | 26 [26-28] | 28 [27-28] | 15 [14-15] |
| Delete 28194 entries, s | 0.85 | 30 | 32 | 30 | 12 |

What limits NFS here, from the client's per-operation statistics
(`/proc/self/mountstats`) while creating 1000 small files:

- Every NFS call costs about 0.3 ms. The node-to-node ping is 0.25 ms at
  best, so this is the network between the VMs. Host networking would not
  remove it. A file create takes four calls.
- A committed write costs 1.3 to 1.6 ms, which is one flush of the Cinder
  volume. The kernel server with a `sync` export also commits every create
  and delete (1.0 ms each). Ganesha does not.
- NFS 4.2 and `nconnect` change nothing, because these workloads issue one
  call at a time. The kernel server alone changes nothing either.
- The `async` export skips the commit. It doubles small-file speed and
  matches Cinder for large writes. It also acknowledges `fsync` without
  writing to disk, so a server crash can lose data that applications were
  told was safe. Even so, `pip install` stays 5x slower than Cinder because
  the network cost remains.

### Disk image on NFS

A probe of a different design: one sparse 20G ext4 image file per home, stored
on NFS and loop-mounted on the notebook node. Small-file work then stays in
the node's page cache and reaches NFS as a few large writes. Three runs per
server, one privileged pod, no errors.

| Test | Cinder | Image on Ganesha 4.1 | Image on kernel sync 4.2 |
| --- | --- | --- | --- |
| pip install, 21819 entries, s | 7.9 | 11.9 [11.7-12.0] | 11.0 [10.9-11.3] |
| Delete that tree and sync, s | 0.85 | 0.9 [0.8-0.9] | 1.1 [1.1-1.4] |
| 4k write with fsync, IOPS | 654 | 222 | 264 |

After the delete, the image on the 4.2 mount shrank back to 151M on the server,
because `discard` punches holes through NFS 4.2. On the 4.1 mount it stayed
at 1.2G.

The pilot now uses this design through the `home-image-csi` driver, with
direct I/O on the loop device and ext4 multi-mount protection. Measured on
2026-11-20 from an unprivileged pod through the driver, on the deployed
Ganesha server with NFS 4.2, three runs: `pip install` took 12.3 s
[12.2-12.4], and deleting the tree took 1.0 s. The image shrank back to 79M on
the server afterwards. A single probe run gave 90 MiB/s for sequential writes
and reads, 5443 read and 2329 write IOPS for random 4k I/O, and 201 IOPS for
4k writes with fsync. The fsync rate is about a third of Cinder's.

The kernel server test loaded the `nfsd` module on the `default-worker` node.
`rpc.mountd` 2.6.2 from Debian 12 crashed on a `crossmnt` root export; use
`nohide` on the child exports instead. Without `nfsdcld` the kernel server
logs that client recovery tracking is unavailable.
