# Dynamic Shell Completions

`knot` generates dynamic, live peer-aware tab completions for **`oslo`**, **`bash`**, **`zsh`**, and **`fish`**.

Instead of static hardcoded subcommand lists, completions call the fast built-in `knot _complete` helper (which queries the live daemon socket or local `roster.lock` in ~1 ms) to complete:

- **Top-level commands AND live peer names** (for direct `knot <peer>` shorthand).
- **Peer names** for `ssh`, `sh`, `ping`, `check`, `peer`, `peers`, `ls`, `revoke`, `proxy`, `facts`, `run`, `exit`.
- **`<peer>:` targets** for `knot cp`.
- **Registered pipe tools** (`desk`, `oslo`, `hexe`, `besa`, custom tools) for `knot pipe <peer> <TAB>` and `knot sync <TAB>`.
- **Configured tunnel names + peers** for `knot tunnel up <TAB>`.

## Installing Completions

### oslo (Lua)

```sh
mkdir -p ~/.config/oslo/completions
knot completions oslo > ~/.config/oslo/completions/knot.lua
```

### bash

```sh
# Add to ~/.bashrc
eval "$(knot completions bash)"
```

### zsh

```sh
# Add to ~/.zshrc (after compinit)
eval "$(knot completions zsh)"
```

### fish

```sh
knot completions fish > ~/.config/fish/completions/knot.fish
```

## Underlying `_complete` Helper

You can also call `knot _complete` directly in your own scripts, fzf pickers, or shell widgets:

```sh
knot _complete commands     # all built-in subcommands
knot _complete peers        # active trusted peer names (excluding self)
knot _complete peers-colon  # active peers formatted as `<name>:`
knot _complete tools        # registered QUIC pipe tools
knot _complete tunnels      # configured tunnel names + active peers
```
