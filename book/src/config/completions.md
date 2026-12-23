# Dynamic Shell Completions

`knot` generates dynamic, live peer-aware tab completions for **`oslo`**, **`bash`**, **`zsh`**, and **`fish`** under `knot n config completions`.

Completions call the built-in `knot _complete` helper (which queries the live daemon socket or local multi-mesh `meshes/<mesh_id>/roster.lock` in ~1 ms) to complete:

- **Top-level groups (`n`, `m`, `w`, `p`) AND live peer names** (for direct `knot <peer>` shells, including bridged aliases).
- **Group subcommands** for `knot n <TAB>` (`run`, `status`, `key`, `doctor`, `logs`, `config`), `knot m <TAB>` (`ls`, `top`, `invite`, `join`, `revoke`, `allow`, `deny`, `policy`, `group`, `net`, `cap`, `bridge`, `ping`, `facts`, `acl`), `knot w <TAB>`, and `knot p <TAB>`.
- **Peer names** for `m ls`, `m revoke`, `m ping`, `m facts`, `m acl check`, `w vpn exit`, `w proxy`, `p open`, `p nc`.
- **`<peer>:` targets** for `knot p cp`.
- **Registered pipe tools** for `knot p open <peer> <TAB>`.
- **Configured tunnel names + peers** for `knot w tun up <TAB>`.

## Installing Completions

### oslo (Lua)

```sh
mkdir -p ~/.config/oslo/completions
knot n config completions oslo > ~/.config/oslo/completions/knot.lua
```

### bash

```sh
# Add to ~/.bashrc
eval "$(knot n config completions bash)"
```

### zsh

```sh
# Add to ~/.zshrc (after compinit)
eval "$(knot n config completions zsh)"
```

### fish

```sh
knot n config completions fish > ~/.config/fish/completions/knot.fish
```

## Underlying `_complete` Helper

```sh
knot _complete groups         # n, m, w, p
knot _complete subcommands m  # subcommands for a group
knot _complete peers          # active trusted peer names (excluding self)
knot _complete peers-colon    # active peers formatted as `<name>:`
knot _complete tools          # registered QUIC pipe tools
knot _complete tunnels        # configured tunnel names + active peers
```
