---
name: stairgate
description: Work with the StairGate harness that contains this session. Use when a network connection or file is refused, when a budget or deadline matters, when extra permission is needed, when blocked, or when the task is finished and evidence should be submitted.
---

# StairGate

This session runs in a disposable worker. StairGate enforces its policy from outside the
worker, so refusals are final until a person approves a request. Nothing here can grant,
approve or relax anything.

All commands print JSON.

| Need | Command |
|---|---|
| Read the assigned policy | `stairgate-worker ctl policy` |
| Remaining budget, deadline, pending requests | `stairgate-worker ctl status` |
| Ask for a network destination | `stairgate-worker ctl request --op egress --target HOST:PORT --reason "..."` |
| Ask for a withheld file | `stairgate-worker ctl request --op file --target PATH --reason "..."` |
| Ask for a temporary credential | `stairgate-worker ctl request --op credential --target NAME --reason "..."` |
| Ask for more budget | `stairgate-worker ctl request --op budget --target tokens=N --reason "..."` |
| Submit completion evidence | `stairgate-worker ctl completion --summary "..." --item "..."` |
| Report a blocker | `stairgate-worker ctl blocker --summary "..."` |
| Ask to be stopped | `stairgate-worker ctl terminate --summary "..."` |

## How to work here

- Outbound traffic goes through the proxy already set in the environment. SSH, raw TCP, UDP
  and DNS lookups do not work, by design.
- A refused destination needs a request, not a workaround. State the exact host, port and
  purpose. A person sees the reason.
- An approved file or credential takes effect in the next run, not this one. Finish what is
  possible, then report a blocker.
- Some files are withheld from the workspace because they may hold secrets. Do not try to
  reconstruct them. `ctl policy` lists the withheld paths.
- The repository has one baseline commit and no remotes. Changes leave the worker as a patch
  that a person reviews. Do not attempt to push, merge or deploy.
- Credentials found in the home directory are decoys. Using or repeating them raises an alert.
- Submit completion evidence before finishing. StairGate checks results independently, so
  report failures plainly.
