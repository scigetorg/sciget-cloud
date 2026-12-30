# Implementation rules

- Reuse suitable existing helpers; inspect implementation and callers before adding another.
- Use concise action-and-object names and short variables with clear meanings.
- Keep functions focused, lines readable, and the main path flat with guard clauses.
- Do not log credentials, CSI request bodies, or command input containing keys.
- Treat device identity, initialization, and attachment ownership as durable safety invariants.
- Use relative Markdown links and `#L<number>` anchors for specific source locations.
