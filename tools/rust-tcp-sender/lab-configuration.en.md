# Linux experimental sender configuration

**English** · [简体中文](lab-configuration.md)

Mainline qtcp's formal performance comparisons use only controlled qtcp endpoints; the standard TCP baseline is run independently by the Linux kernel. Older standard-peer compatibility, application capability markers, and BBR experiment-arm documentation remain in the `experiments/rust-tcp-compat` branch.

See [library integration and configuration](../../CONFIGURATION.en.md) and [mainline comparison script](brutal-lab/compare.sh).

```sh
sudo env MODES='linux-bbr qtcp-dual-fixed' \
  bash tools/rust-tcp-sender/brutal-lab/compare.sh /path/to/smoltcp-cost /path/outside/repo/results
```

`qtcp-dual` uses automatic probing; `qtcp-dual-fixed` sets a fixed goodput target. Both sides use irrevocable SACK without inserting capability markers. If TCP Brutal is already installed and loaded on the test host, add `linux-brutal`. Fixed goodput targets are converted to IP-layer budgets based on actual transmission costs; copies and retransmissions consume the same budget.

Experimental tools read environment variables; production applications read their own configuration. Old marker switches and the old `controlled_sack` switch must not be used.
