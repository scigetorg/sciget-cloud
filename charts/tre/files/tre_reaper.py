"""Loops that end sessions which should not exist and apply new configuration."""

import asyncio
import hashlib
import logging
import os
import signal

from kubernetes_asyncio.client import ApiException
from kubespawner.clients import load_config, shared_client
from tre_db import role_prefix

REAP_SECONDS = 60
WATCH_SECONDS = 5
SESSION_SELECTOR = "component=singleuser-server"
PROXY_SELECTOR = "app=jupyterhub,component=proxy"
USERNAME_ANNOTATION = "hub.jupyter.org/username"
# Seconds, so that an unreachable API server cannot hold a loop up.
API_TIMEOUT = 30

# A child of the hub's own logger, so INFO records reach the hub log.
log = logging.getLogger("JupyterHub.tre")


def directory_digest(*directories):
    """Hash mounted ConfigMap and Secret files by name and content."""
    digest = hashlib.sha256()
    for directory in directories:
        for path in sorted(directory.iterdir()):
            if path.name.startswith("..") or not path.is_file():
                continue
            digest.update(path.name.encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


async def delete_pod(api, namespace, name, **options):
    """Delete a pod. One that is gone already is no error."""
    try:
        await api.delete_namespaced_pod(
            name, namespace, _request_timeout=API_TIMEOUT, **options
        )
    except ApiException as error:
        if error.status != 404:
            raise


async def replace_pods(namespace, selector, seen):
    """Delete the pods that ran at the time `seen`, unless they already end.

    Creation times are whole seconds, so a pod of that same second is left alone.
    If it is an old one after all, the caller sees that again and retries.
    """
    load_config()
    api = shared_client("CoreV1Api")
    pods = await api.list_namespaced_pod(
        namespace, label_selector=selector, _request_timeout=API_TIMEOUT
    )
    for pod in pods.items:
        if pod.metadata.deletion_timestamp:
            continue
        if pod.metadata.creation_timestamp >= seen.replace(microsecond=0):
            continue
        await delete_pod(api, namespace, pod.metadata.name)


class Reaper:
    def __init__(self, namespace, allowed_users, broker, watched_directories, loaded_digest):
        """`loaded_digest` was taken before anything was read from the directories."""
        self.namespace = namespace
        self.allowed_users = allowed_users
        self.broker = broker
        self.watched_directories = watched_directories
        self.loaded_digest = loaded_digest

    async def _stop(self, api, username, pod_name):
        try:
            await delete_pod(api, self.namespace, pod_name, grace_period_seconds=0)
        except Exception:
            # One stuck pod must not shield the others or their database roles.
            log.exception(
                "TRE session not stopped, retrying: user=%s is not in allowedUsers, pod=%s",
                username, pod_name,
            )
        else:
            log.warning(
                "TRE session stopped: user=%s is not in allowedUsers, pod=%s",
                username, pod_name,
            )

    async def stop_unlisted_sessions(self, api):
        """Delete pods of users who are not allowed; return the role prefixes of the others.

        A pod that has ended does not count: its role is of no more use. Nor does
        one that could not be deleted: it loses its role now, and the next pass
        tries the pod again.
        """
        roles, unlisted = set(), []
        pods = await api.list_namespaced_pod(
            self.namespace, label_selector=SESSION_SELECTOR, _request_timeout=API_TIMEOUT
        )
        for pod in pods.items:
            username = (pod.metadata.annotations or {}).get(USERNAME_ANNOTATION)
            if username in self.allowed_users:
                if pod.status.phase not in ("Succeeded", "Failed"):
                    roles.add(role_prefix(username))
            else:
                unlisted.append(self._stop(api, username, pod.metadata.name))
        # Together, so that slow deletions do not add up before the database's turn.
        await asyncio.gather(*unlisted)
        return roles

    async def run_once(self, api):
        # None may keep sessions from being ended, nor one another.
        for work, failure in (
            (self.broker.end_cursors, "TRE files of cursors not checked for the time limit, retrying"),
            (self.broker.cancel_overdue, "TRE statements not checked for the time limit, retrying"),
            (self.broker.release_queue, "TRE notification queue not released, retrying"),
        ):
            try:
                await work()
            except Exception:
                log.exception(failure)
        await self.broker.reap(lambda: self.stop_unlisted_sessions(api))

    def restart_on_new_config(self):
        """allowedUsers and secrets are read at startup, so start again to apply them."""
        if directory_digest(*self.watched_directories) != self.loaded_digest:
            log.warning("TRE configuration changed on disk, restarting the hub")
            os.kill(os.getpid(), signal.SIGTERM)

    async def reap_forever(self):
        load_config()
        api = shared_client("CoreV1Api")
        while True:
            try:
                await self.run_once(api)
            except Exception:
                # Sessions still end by the deadline of their pod and role.
                log.exception("TRE reaper pass failed, retrying")
            await asyncio.sleep(REAP_SECONDS)

    async def watch_forever(self):
        """Apart from the reaper, so that a slow database cannot delay a removal."""
        while True:
            try:
                self.restart_on_new_config()
            except OSError:
                log.exception("TRE configuration cannot be read, retrying")
            await asyncio.sleep(WATCH_SECONDS)
