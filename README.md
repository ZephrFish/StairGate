# StairGate

Run coding agents such as Claude Code and Codex without giving them your machine. Think of it like the stair gate you'd put up
for a toddler (they still get to play, just not on the stairs).

The agent works on a filtered copy of your repository inside a throwaway container (no network and none of your own files or
credentials in there). Its only way out is through a gateway that applies your policy. When it's finished you get a patch back
and nothing touches your repository until you've approved it.

![Two finished agents and one waiting for approval to reach docs.python.org](docs/images/overview.png)

## Quick start

You'll need Docker's command line, git and Colima if you're on macOS (also Claude Code or Codex if you want to use your own
Claude or ChatGPT plan). If you've got an Apple Silicon Mac then you can grab the
[latest release](https://github.com/ZephrFish/StairGate/releases/latest):

```sh
curl -L https://github.com/ZephrFish/StairGate/releases/download/v0.1.0/stairgate-v0.1.0-macos-arm64.tar.gz | tar xz
cd stairgate-v0.1.0-macos-arm64
```

For anything else (or if you'd rather build it yourself) you'll need Go 1.27, then clone the repository, run `make build` and
`cd dist`. After that it's the same either way:

```sh
./stairgate setup                  # starts the VM and signs in to Claude and ChatGPT
./stairgate approvers add me       # so that you can approve patches

./stairgate run claude --repo ~/src/shop --check '["go","test","./..."]' -- "Fix the failing tests"
./stairgate apply SESSION          # shows the patch, then asks
./stairgate ui                     # watch, pause and stop agents in a local page
```

The [guide](docs/guide.md) covers the rest, including toolchains, profiles, API keys and running one agent after another.

## What you get

So what can the agent see? It gets your code, however `.env` files, keys and anything with recognised credentials in it are left
out of the copy. It can only reach the hosts that a profile names (you can approve more). It never holds your login either, as
the gateway adds that to each request on the way out. Requests to the model are also scanned and any secrets it recognises get
redacted.

Each run has limits on time, memory, processes, tokens and estimated cost. There's also a signed log that's kept out of the
agent's reach. If it all goes a bit wrong, `stairgate kill --all` stops everything.

![Resources, refused connection and withheld .env file of one agent](docs/images/detail.png)

In the screenshots `build` and `review` are Claude Code and Codex working on a demo project (`docs` is just a script).

## What it won't stop

- Anything the agent can read, it can also send to its model provider.
- A patch can still be malicious, so read it before you apply it!

## Thanks

Hat tip to Dan Cuthbert for [SandboxCheckr](https://github.com/danielcuthbert/SandboxCheckr). StairGate's tests can use it as a
second opinion on their own sandbox.

## Licence

[MIT](LICENSE)
