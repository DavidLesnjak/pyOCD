---
title: SEGGER RTT and SystemView
---

[SEGGER Real Time Transfer (RTT)](https://www.segger.com/products/debug-probes/j-link/technology/about-real-time-transfer/) exchanges data between target and the host through buffers in target RAM. The debug probe accesses the buffers while the target runs. An *up* channel carries data from the target to the host, and a *down* channel carries data from the host to the target. Channel 0 is typically used for console I/O.
See the [SEGGER RTT documentation](https://kb.segger.com/RTT).

[SEGGER SystemView](https://www.segger.com/products/development-tools/systemview/) application displays runtime events such as task switches and interrupts on a timeline. The target firmware writes these events to an RTT up-channel buffer in RAM. The host reads the buffer through the debug probe while the target runs. See the [SystemView User Guide](https://doc.segger.com/UM08027_SystemView.html).

The pyOCD `run` and `gdbserver` subcommands support RTT and SystemView.
Use the <a href="https://pyocd.io/docs/options.html#rtt-and-systemview-options">RTT and SystemView session options</a>
to enable and configure them.

> **Note.** The pyOCD `rtt` subcommand is being deprecated.
> See the [migration guide](#migrating-from-pyocd-rtt-to-run).

## Configuration

RTT and SystemView are configured through [pyOCD session options](#rtt-session-option).
The `rtt` option takes a YAML list that specifies where pyOCD looks for the RTT control block, which
channels it uses, and how each channel is routed through its `mode`. Additional session options are
available for SystemView.

On the command line, each `-O NAME=VALUE` argument sets one pyOCD session option.
Repeat `-O` to set multiple options. Quote the entire `rtt=...` argument so the shell passes the YAML list
as a single value. The same syntax applies to the [SystemView file recording options](#systemview-options).

The following [session options](https://pyocd.io/docs/options.html#rtt-and-systemview-options) are available to configure RTT and SystemView.

### rtt session option

On multicore targets, `pname` identifies the processor. An entry without `pname` applies to all processors,
and processor-specific settings take precedence.

#### RTT control block

- `address` specifies the control block address or the start of the scan range when `size` is set.
- `size` specifies the scan length in bytes.
- `auto-detect` enables a scan of the default RAM region. If an explicit address or range is also
  configured, pyOCD tries it first and scans the default region if the explicit search fails. Defaults to `true`.

#### RTT channels

Each `channel` entry has a `number` that matches the firmware configuration. To choose where pyOCD routes
the data, set `mode` to one of the supported RTT channel modes below.

- `stdio` uses pyOCD's standard input and output. The `stdio_mode` session option selects the console, a file,
  or a TCP server.
- `file` saves raw RTT output to `file-out` and can send input from `file-in` to the target.
- `server` exposes a raw RTT channel over TCP on `localhost` at the configured `port`.
- `systemview` records SystemView events to an `.SVDat` file.
- `systemview-server` streams SystemView events over TCP for live recording with the
  [IP Recorder](https://doc.segger.com/UM08027_SystemView.html#IP_Recorder) in
  [SEGGER SystemView](https://www.segger.com/products/development-tools/systemview/). The recorder connects to
  `localhost` at the configured `port`.

### SystemView options

To capture SystemView data, at least one RTT channel must be configured in `systemview` or `systemview-server` mode.

The following options apply when an RTT channel uses systemview mode.

- `systemview_file` sets the path to the `.SVDat` output file.
- `systemview_auto_start` controls whether pyOCD sends the start command. Defaults to `true`.
- `systemview_auto_stop` controls whether pyOCD sends the stop command. Defaults to `true`.

### Examples

#### 1. Fixed control-block address, channel 0 in `stdio` mode

Pass these options to the pyOCD `run` subcommand to check for the RTT control block at `0x20000100`
and route channel 0 to the console.

```sh
-O stdio_mode=console -O 'rtt=[{control-block: {address: 0x20000100}, channel: [{number: 0, mode: stdio}]}]'
```

#### 2. Control block scan range, channel 0 in `server` mode

Pass these options to the pyOCD `run` subcommand to scan 128 KiB starting at `0x20000100` for the RTT
control block and expose channel 0 over TCP at `localhost:19021`.

```sh
-O 'rtt=[{control-block: {address: 0x20000100, size: 0x20000}, channel: [{number: 0, mode: server, port: 19021}]}]'
```

#### 3. Auto-detect control block, channel 0 in `systemview` mode

Pass these options to the pyOCD `run` subcommand to scan the default RAM region for the RTT control
block and record SystemView events from channel 0 to an `.SVDat` file.

```sh
-O 'rtt=[{control-block: {auto-detect: true}, channel: [{number: 0, mode: systemview}]}]'
```

The generated `.SVDat` file can be opened and analyzed in
[SEGGER SystemView](https://www.segger.com/products/development-tools/systemview/).

#### 4. Auto-detect control block, channel 0 in `systemview-server` mode

Pass these options to the pyOCD `run` subcommand to scan the default RAM region for the RTT control
block and stream SystemView events from channel 0 for live recording.

```sh
-O 'rtt=[{control-block: {auto-detect: true}, channel: [{number: 0, mode: systemview-server, port: 19111}]}]'
```

In [SEGGER SystemView](https://www.segger.com/products/development-tools/systemview/), open
**Target** > **Recorder Configuration** and select the
[IP Recorder](https://doc.segger.com/UM08027_SystemView.html#IP_Recorder). Connect to `localhost` on port `19111`,
the default IP Recorder port, and start recording.


# Configuration with `cbuild-run.yml`

For CMSIS-Toolbox projects, `--cbuild-run` loads RTT and SystemView settings from the generated
`.cbuild-run.yml` file. See the
[CMSIS-Toolbox RTT and SystemView configuration reference](https://open-cmsis-pack.github.io/cmsis-toolbox/pyOCD-Debugger/#rtt).

### Example
#### Fixed control-block address, channel 0 in `stdio` mode (`cbuild-run.yml`)

The generated `MySolution+MyTarget.cbuild-run.yml` file provides the target configuration. This excerpt shows
how pyOCD checks for the RTT control block at `0x20000100` and routes channel 0 to the console.

```yaml
cbuild-run:
  debugger:
    stdio:
      - mode: console
    rtt:
      - control-block:
          address: 0x20000100
        channel:
          - number: 0
            mode: stdio
```

```sh
pyocd run --cbuild-run MySolution+MyTarget.cbuild-run.yml
```

## Migrating from pyOCD `rtt` to `run` subcommand

The pyOCD `run` subcommand can replace the pyOCD `rtt` subcommand for both console I/O and file logging.
Use the `rtt` session option to configure RTT control block discovery and route each channel. The table
below maps the legacy options to their new settings, and the examples show both migrations.

| pyOCD `rtt` command-line option | `rtt` session option for pyOCD `run` |
| --- | --- |
| `-a`, `--address` | `control-block: {address: <address>}` |
| `-s`, `--size` | `control-block: {address: <start>, size: <bytes>}`. When `size` is specified, `address` is also required. |
| Neither `--address` nor `--size` specified | `control-block: {auto-detect: true}` |
| `--up-channel-id`, `--down-channel-id` | Set `number: <channel>` in the `channel` entry. The same number applies to both directions when both exist. |
| Neither `--up-channel-id` nor `--down-channel-id` specified (both default to `0`) | Set `number: 0` in the `channel` entry. |
| `-d <file>`, `--log-file <file>` | Set `mode: file` and `file-out: <file>` in the `channel` entry. |
| No `--log-file` specified (defaults to console) | Set `mode: stdio` in the `channel` entry and set `-O stdio_mode=console`. |

### Migration examples

#### 1. Console I/O

Scan the default RAM region for the RTT control block and route channel 0 to the console.

**pyOCD `rtt` subcommand**

```sh
pyocd rtt --target '<target>'
```

**pyOCD `run` subcommand**

```sh
pyocd run --target '<target>' -O stdio_mode=console -O 'rtt=[{control-block: {auto-detect: true}, channel: [{number: 0, mode: stdio}]}]'
```

#### 2. File logging

Check for the RTT control block at `0x20000100` and save raw output from channel 0 to `out.bin`.

**pyOCD `rtt` subcommand**

```sh
pyocd rtt --target '<target>' --address 0x20000100 -d out.bin
```

**pyOCD `run` subcommand**

```sh
pyocd run --target '<target>' -O 'rtt=[{control-block: {address: 0x20000100}, channel: [{number: 0, mode: file, file-out: out.bin}]}]'
```
