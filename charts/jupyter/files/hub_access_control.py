"""Hub-side access revocation helpers.

These helpers deliberately operate on the JupyterHub user record. They stop
servers and revoke sessions/tokens without deleting the user or their home PVC.
"""

import inspect


async def revoke_user_access(app, username):
    """Stop *username* and invalidate Hub credentials, preserving all storage."""

    user = app.users.get(username)
    if user is None:
        app.log.info("Access revoked for %s; no Hub user record exists", username)
        return {"servers_stopped": 0, "tokens_deleted": 0, "codes_deleted": 0}

    servers_stopped = 0
    for server_name, spawner in list(user.spawners.items()):
        if not (spawner.active or spawner.ready or spawner.pending or spawner.server):
            continue
        try:
            result = user.stop(server_name)
            if inspect.isawaitable(result):
                await result
            servers_stopped += 1
        except Exception:
            app.log.exception(
                "Failed to stop server %r while revoking access for %s",
                server_name,
                username,
            )

    # Rotating cookie_id invalidates all browser login cookies for this user.
    from jupyterhub.utils import new_token

    orm_user = user.orm_user
    orm_user.cookie_id = new_token()
    tokens_deleted = len(list(orm_user.api_tokens))
    codes_deleted = len(list(orm_user.oauth_codes))
    for token in list(orm_user.api_tokens):
        app.db.delete(token)
    for code in list(orm_user.oauth_codes):
        app.db.delete(code)
    app.db.commit()

    app.log.warning(
        "Revoked access for %s: stopped=%d tokens=%d oauth_codes=%d; home preserved",
        username,
        servers_stopped,
        tokens_deleted,
        codes_deleted,
    )
    return {
        "servers_stopped": servers_stopped,
        "tokens_deleted": tokens_deleted,
        "codes_deleted": codes_deleted,
    }
