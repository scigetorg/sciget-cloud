# Keep notebook pods up during long-running work

The idle culler stops a notebook server after a period with no activity. A jupyter-scheduler job or a scigent.ai agent run does not count as activity on its own, so the culler can stop the pod while the work runs.

The activity keepalive is a Jupyter Server extension that is on by default. Every `pollSeconds`, it looks for:

- jupyter-scheduler jobs with status `IN_PROGRESS` in `scheduler.sqlite` in the Jupyter data directory.
- scigent.ai runs with status `preparing`, `starting`, `running`, or `waiting`, on threads that are not deleted, in `userdata/statev2.sqlite` under `$T3CODE_HOME` or `$NEURODESKTOP_T3_CODE_HOME` (default `~/.t3`).

While it finds one, it reports server activity to the hub. It opens both databases read-only. If it cannot read a database, it treats that source as idle and normal culling applies.

## Configure it

It is on by default with a cap of 168 hours (7 days). To change the cap or turn it off, set this in your fleet config, then sync the `apps` and `jupyter` Applications:

```yaml
jupyter:
  activityKeepalive:
    enabled: true
    maxHours: 168
    pollSeconds: 60
```

If you install `charts/jupyter` without the `apps` chart, set both `activityKeepalive.enabled` and `jupyterhub.custom.activityKeepalive.enabled` to the same value.

The setting applies to every notebook image, except images that start Jupyter Server with an explicit `--config` file (such as `images/ai-ready`): Jupyter then skips the mounted config and the extension does not load. Servers that are already running pick it up at their next start.

## The cap

A job or run counts for at most `maxHours` after its start or request time. Work that started before the current server did is ignored (within a 300-second clock-skew margin; an abandoned run started within 5 minutes before a rapid restart can still count until the cap), so rows left in a running state by a stopped or killed pod normally do not keep the next one up.

The cap applies to each job or run, not to the server. New jobs or runs that start before the earlier ones expire, such as frequent recurring schedules, can keep a server up for longer than `maxHours`.

A scigent.ai run in the `waiting` state counts too, so a run that waits for the user keeps the server up until the cap.

## Limits

- Recurring schedules only fire while the server is up. The keepalive does not start a stopped server.
- Logging out of the hub still stops the server, because `shutdownOnLogout` is `true`.
- Jobs and agent runs share the CPU and memory limits of the pod.
- The notebook image must have jupyter-scheduler installed for the scheduler part.
- The extension reads the default scheduler database. It does not see a database that you move with `SchedulerApp.db_url`.
- The extension sets `JUPYTER_CONFIG_PATH` on the notebook container. That value replaces one set with `ENV` in the image. A value set through `singleuser.extraEnv` is kept.
