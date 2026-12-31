# Security

Everything in the worker is treated as hostile: the agent, the repository, its dependencies and any tool it runs.
The agent's own settings and prompts are never relied on. Your machine and account, the VM, Docker and the model
provider are trusted.

| Attack | What stops it | What remains |
|---|---|---|
| Read your files or credentials | Nothing of yours is mounted; sensitive files are left out | Secrets in unknown formats under ordinary names |
| Reach other hosts | No network; the gateway dials approved hosts only | Misuse of an approved host |
| Steal your login | It stays in the gateway | A compromised gateway |
| Send secrets to the model | Requests are scanned | Encoded, split or reworded secrets |
| Get out through the provider | Web search, remote tools and stored data are refused | New provider features that look like known ones |
| Weaken policy, approve itself, edit the log | All of that lives on your machine | None known |
| Survive `kill`, or hide what it did | The container is destroyed; processes are watched from the kernel | What an observer cannot see, below |
| Plant a Git hook or CI job | `apply` lists such files and asks separately | Confirming without reading |

If the controller, the gateway or required monitoring fails, the agent is stopped.

## Limits

- **Allowed means leaky.** The provider and every approved host can receive data. HTTPS to an approved host is not inspected.
- **Patches are not judged.** Applied code runs with your rights. A second agent's review is not a control either.
- **Containers share the VM's kernel.** Use the `restricted` profile, with a VM per session, for code you do not trust.
- **The observer** reports processes, file names and connections. It does not see file contents or program arguments.
- **Not redacted:** patches, quarantined workspaces and interactive terminals.
- **Costs are estimates**, and one request can cross a limit.
- **Logins** made with `stairgate login` are stored unencrypted under `~/.stairgate`, readable only by you.
- **Whoever controls your account** controls StairGate, including its keys. Two approvers means two keys, not two people.

Not tested: overnight runs with a live model, AMD64, remote engines, and real AWS credentials.

## Reporting a problem

Please use GitHub's private vulnerability reporting, with synthetic secrets only.
