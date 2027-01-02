<p align="center">
  <img src="docs/assets/jizaihou.svg" width="100%" alt="Jizaihou · 自在法 — stock.bait 10 → 13" />
</p>

<p align="center">
  <a href="README_ZH.md">中文</a> · <a href="https://github.com/zanex-dev/jizaihou/blob/caa074f02f005ecc1ff809d7a977d114bfe2e411/README.md"><strong>📖 Original README</strong></a> · <a href="#demo">Try it</a> · <a href="GUIDE.md#connect">Connect with JRP</a> · <a href="#addons">Plugins</a> · <a href="docs/README.md">Docs</a>
</p>

> **[📖 Want the big picture? Read the original guide →](https://github.com/zanex-dev/jizaihou/blob/0421f043c3f64946b82c263d18ad88b668a2ce9e/README.md)**<br/>
> Explore permissions, design decisions, architecture, benchmarks and integration. Working with the latest source? The [updated technical guide](GUIDE.md) follows the same chapter order.

**“Could you top up my bait to 13 before I go fishing?”**

How much is in your backpack already? How much more do you need? Jizaihou lets an AI assistant look inside an app, do what you’ve allowed it to do and check the result.

[Try it with one command](#demo). You won’t need a game or an AI model. If you’re building an app, you can use the [Jizai Reality Protocol (JRP)](docs/JRP_PROTOCOL_QUICKSTART.md) to tell the assistant what it can see and do.

## Getting ready to fish in Stardew Valley

It’s 7:40 a.m. in Stardew Valley. You’re about to go fishing and you have 10 pieces of bait in your backpack. You need three more.

Imagine you’ve written a mod that shares your inventory and the game clock through JRP. It also adds a “Restock bait” button that moves three pieces of bait from a chest to your backpack with each click.

**How many times should the assistant click?** It checks the inventory first. If you already have 13, it leaves the button alone. If you have 10, it clicks once, then checks that the count reached 13 and the clock still reads 7:40. [How can one snapshot confirm both values?](GUIDE.md#snapshot)

**What if the action is only available on screen?** With your permission, Jizaihou’s [Computer Use tools](GUIDE.md#channels) can find and click the button in the game window. For existing integrations, see the [Stardew Valley and RPG Maker plugins](#addons).

**Sometimes the most important step is to stop.** The click may have worked even if its reply is late. Clicking again could take the count to 16. When an action has an unknown outcome, Jizaihou stops automatic retries so you can check the current state. [When should you stop and how can you continue?](GUIDE.md#uncertain)

## Testing the mod

The bait check passed. The rest of the test suite takes time. A quiet log can mean the process is busy or waiting for input. Jizaihou follows the process and log locally without repeatedly calling a model. [How does it tell when a job has finished?](GUIDE.md#signals)

If a step requires approval, the run card can keep that decision pending after the review process exits successfully. Check the result in another window and decide there. [Try a two-window review](GUIDE.md#approval)

<a id="demo"></a><a id="install"></a>

## Try the inventory check without installing the game

The core uses only the Python 3.15+ standard library. [Download the main branch](https://github.com/zanex-dev/jizaihou/archive/refs/heads/main.zip) and extract it. Run the following from the folder containing `pyproject.toml`.

```bash
python -m jizaihou.cli trainer demo
```

The command starts a temporary farm that changes its bait count from 10 to 13 in memory while the clock stays at `740` (7:40 a.m.). Jizaihou compares two readings over a read-only JRP connection. Expect **1** in `changed_count`. No game, mod or AI model is required. The demo ships with [v0.11.0](https://github.com/zanex-dev/jizaihou/releases/tag/v0.11.0).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/watch-diff-night.png">
  <img src="docs/assets/watch-diff-light.png" alt="The workbench compares two readings. Bait increased by 3 and time remained at 740." width="100%">
</picture>

<a id="jrp"></a><a id="mcp"></a>

[Repeat the check in the workbench](GUIDE.md#workbench) · [Publish app state with JRP](GUIDE.md#connect) · [Give an assistant read-only access via MCP](GUIDE.md#assistant)

<details>
<summary>Run the same inventory check in Python</summary>

Run from the source folder or after installation. The host changes its inventory and the client only reads it.

```python
from jizaihou import JrpLoopbackClient, mount_reality_slot

farm = {"time": 740, "stock": {"bait": 10}}
server = mount_reality_slot(farm, app_name="farm", access_mode="inspect_only")
try:
    client = JrpLoopbackClient()
    before = client.inspect(server.endpoint, "stock.bait")["value"]
    farm["stock"]["bait"] += 3
    after = client.inspect(server.endpoint, "stock.bait")["value"]
    print(before, after, after - before)  # 10 13 3
finally:
    server.stop()
```

</details>

<a id="addons"></a>

## Optional add-ons

- **[General tools](https://github.com/zanex-dev/jizai-addons)** for model diagnostics, context, queue status and privacy settings. Separate downloads include Privacy Guard, Model Fingerprint Lab and Model Observer.
- **[Connection Keepalive](docs/connection_keepalive.md#开始使用)** keeps an approved browser connection or JRP event subscription active for a duration you choose.
- **[Stardew Valley](https://github.com/zanex-dev/jizaihou-stardew)** for playing with one to three AI farmhands on a Windows PC. Requires the game and its mod setup.
- **[RPG Maker](https://github.com/zanex-dev/jizai-rpg)** for inspecting VX Ace saves or connecting to MV/MZ games to view items, actors and variables.

[Full technical guide](GUIDE.md) · [Protocol contract](PROTOCOL.md) · [Glama MCP directory](https://glama.ai/mcp/servers/zanex-dev/jizaihou) · [Report a problem](https://github.com/zanex-dev/jizaihou/issues)

## License and contributions

- **Default Scope**: Except for the MIT whitelist below and third-party materials with their own notices, all other repository files use the [PolyForm Noncommercial License 1.0.0](LICENSE) (`PolyForm-Noncommercial-1.0.0`, Noncommercial Source-Available); uses outside its Permitted Purpose require prior written authorization from zanex-dev. The `adapter_emitter.py` generator source, runtime-dependent `python_embed` helper, and entire kernel are included and are not MIT-exempt.
- **MIT Whitelist**: Public protocol specifications (`*PROTOCOL*.md`, `docs/JRP_SPEC.md`) and only the generated outputs of the three standalone cross-process client templates (`node_preload`, `blender_addon`, `godot_autoload`) are licensed under [MIT](https://spdx.org/licenses/MIT.html); retain the copyright and permission notice when copying or redistributing the specification, templates, or substantial portions thereof. Copyright (c) 2026 zanex-dev.
- **Contributions**: Issues and discussions are welcome; without a prior written contributor license agreement granting `zanex-dev` commercial dual-licensing rights, external code pull requests are not merged and external copyrightable patches or contributions submitted via Issues, Discussions, or other channels are not incorporated (factual feedback may be independently re-implemented).
