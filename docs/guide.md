# Guide

If you're looking for a specific command, `stairgate help` lists them all (add `--json` to any that print results).

## Profiles

Choose one with `--profile`. The default is `development`.

| Profile | For | What it allows |
|---|---|---|
| `readonly` | Reviews | No changes, model only |
| `development` | Everyday work | Common package registries; more if you approve |
| `restricted` | Sensitive or untrusted code | A VM per session, model only, two approvers |
| `overnight` | Unattended work | Three attempts, token and cost limits, no requests for more |
| `preproduction` | Migration tests | Nothing until two people approve, for 30 minutes |
| `laboratory` | Studying agents | Synthetic data and test endpoints only |

You can also write your own in `~/.stairgate/policy/NAME.yaml`, using the files in `internal/profiles/` as examples. A repository
can have its own `.stairgate.yaml` too, however it can only tighten a policy and never loosen it.

Not sure what you've ended up with? `stairgate policy explain` shows the result. If something was refused that you wanted,
`stairgate policy suggest SESSION` shows which rules would have allowed it.

## Projects

```sh
stairgate register repo shop ~/src/shop --profile development --base node:24-trixie-slim
```

`--base` is a Debian-based image with the tools your project needs. You can also give a `--check` command, which decides whether
a run succeeded (repeat it if you have several). Checks run after the agent has stopped, in a fresh container without a network.

## One agent after another

```yaml
# stairgate run --workload review.yaml
version: 1
name: build-and-review
agents:
  - {name: build, repository: shop, runtime: claude, task: "Fix the failing tests.", completion: [["npm", "test"]]}
  - {name: review, repository: shop, runtime: codex, after: build, task: "Review the change.", completion: [["npm", "test"]]}
```

Agents without `after` run side by side. If you give one an `after` then it starts from the earlier agent's result, as long as
that agent succeeded and both are allowed to see the same files. Each patch only holds its own changes though, so you'll need to
apply them in order. If you want to read what an agent said, it's in `~/.stairgate/results/SESSION/output.log`.

On macOS, start long runs with `caffeinate -is` as they'll end if your machine goes to sleep.

## Signing in

`stairgate login claude` and `stairgate login chatgpt` let you use your own plans. These logins are separate from the ones
you already have, so your normal Claude Code and Codex setup isn't touched.

Plans are meant for your own use and their limits still apply. Anthropic
[intends its plans](https://code.claude.com/docs/en/legal-and-compliance) for its own applications. OpenAI
[recommends API keys](https://learn.chatgpt.com/docs/auth/ci-cd-auth) for automation and also rules out plan logins in the CI of
public repositories.

If you'd rather use API keys, run `setup --no-claude --no-chatgpt` first. For Anthropic, export `STAIRGATE_ANTHROPIC_API_KEY`.
For OpenAI, set `auth_scheme: api-key` under `openai` in `~/.stairgate/config.yaml` then export `STAIRGATE_OPENAI_API_KEY`.

The costs you'll see are what the API would charge, even when you're on a plan.

## Other agents

```sh
stairgate register runtime omp
stairgate register runtime NAME --provider openai -- COMMAND "{task}"
```

If you're adding a command of your own, set `base_url_env` and `token_env` in `~/.stairgate/registry.yaml` to the variables it
reads. It has to speak the Anthropic Messages or OpenAI Responses format and respect proxy settings.

Agents other than Claude Code and Codex can only use your plan if you add `--allow-subscription`. Be careful with this one
though, as the provider may refuse them or act on your account.

## Approvals

What happens when an agent needs something it doesn't have? It can ask for a host, a withheld file or more budget, then the run
pauses until you decide.

```sh
stairgate approvals list
stairgate approve REQUEST --as me
stairgate revoke REQUEST
```

An approval covers one exact operation and it does expire. If you approve a file, the agent gets it in the next run rather than
the current one. Your approver keys are kept in `~/.stairgate/keys` by default, however you can use `--key FILE` to keep them
somewhere else (a removable drive is safer).

## Looking and stopping

| To | Run |
|---|---|
| See sessions, or one in detail | `stairgate status`, `stairgate report SESSION` |
| Read or check the log | `stairgate events SESSION`, `stairgate audit --all` |
| Use a local web page | `stairgate ui` |
| Pause or continue | `stairgate suspend SESSION`, `stairgate resume SESSION` |
| Cut the network | `stairgate network off SESSION` |
| Stop | `stairgate kill SESSION`, or `--all`; `--quarantine` keeps the workspace |
| Clean up after a crash | `stairgate reconcile` |

## Exit codes

0 success, 1 error, 2 usage, 3 denied by policy, 4 approval required, 5 limit reached, 6 task or check failed, 7 terminated,
8 enforcement failed and the run was stopped, 9 log failed verification.

## Development

You can run `make test` and `make lint` without setting anything else up. `stairgate test` goes further and attacks a real
worker, then judges the result only by what can be seen from outside. Run it if you've changed StairGate, an agent or the
engine. You can also add `--sandboxcheckr PATH` to get a second opinion from
[SandboxCheckr](https://github.com/danielcuthbert/SandboxCheckr).

If you want to use another Docker engine, set it as `engine.host` in `config.yaml`. Give StairGate a machine of its own though,
as access to Docker is as good as root.
