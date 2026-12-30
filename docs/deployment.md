# Deployment

On Linux, you can run the [collector](collector.md) as a systemd service.
The example configuration listens on UDP port 9995, writes five-minute
Parquet files, and serves metrics on `127.0.0.1:9090`.

## systemd

The [sample unit](../contrib/systemd/rustflow-collector.service) expects
the RustFlow binary at `/usr/local/bin/rustflow`. If you installed it
elsewhere, adjust `ExecStart` in the unit to match.

From the repository root, install the unit and its environment file.

```bash
sudo cp contrib/systemd/rustflow-collector.service /etc/systemd/system/
sudo mkdir -p /etc/rustflow
sudo cp contrib/systemd/collector.env /etc/rustflow/
sudo systemctl daemon-reload
```

Edit `RUSTFLOW_ARGS` in `/etc/rustflow/collector.env` to change the
collector options. That way, you can replace the unit during upgrades
without losing your settings. The service needs this file to start.

The unit runs under the `rustflow` account. If that account doesn't
exist yet, create it before starting the service.

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin rustflow
```

On first start, `StateDirectory=rustflow` tells systemd to create
`/var/lib/rustflow` and give the service user ownership of it.

Enable the collector at boot and start it now.

```bash
sudo systemctl enable --now rustflow-collector
```

Check that the service is running.

```bash
systemctl status rustflow-collector
```

To follow the collector's logs as traffic arrives, use `journalctl`.

```bash
journalctl -u rustflow-collector -f
```

## UDP socket buffers

If the collector [drops datagrams](collector.md#receive-buffer) during
bursts of traffic, check the kernel's default and maximum receive
buffer sizes.

```bash
sysctl net.core.rmem_default
sysctl net.core.rmem_max
```

The collector requests 4 MiB per socket by default. If you increase
`--recv-buffer`, make sure `net.core.rmem_max` is at least as large as
the requested size.

For example, to set both the system default and the maximum to 16 MiB,
add these lines to `/etc/sysctl.d/90-rustflow.conf`. Choose values that
fit your traffic volume and available memory.

```conf
net.core.rmem_default = 16777216
net.core.rmem_max = 16777216
```

Apply the settings with `sysctl`.

```bash
sudo sysctl --system
```

## Privileged ports

On Linux, binding to a port below 1024 typically requires extra privileges.
For a collector you run directly, you can grant the binary permission to
bind to those ports.

```bash
sudo setcap 'cap_net_bind_service=+ep' /usr/local/bin/rustflow
```

Ports 1024 and above normally need no extra permissions. The sample
service uses port 9995.

## Packet capture

The [IPFIX exporter](exporter.md) reads packets directly from a network
interface. If your account lacks capture permissions, you can run the
exporter as root.

```bash
sudo rustflow export -i eth0
```
