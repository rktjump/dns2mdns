# dns2mdns

## what is this?
a bridge to resolve mdns hostnames over regular dns.

## what is the purpose?
remote homelabbing, mostly.  I want my homelab lan hosts easily accessible over tailscale, and I still run the ISP-provided router, so have no control over dns; this is a good-enough workaround until I get myself a big boy's router/switch setup.

I run this bridge with a custom zone `lan.homelab.tld`, and set up tailscale to forward dns queries of this zone to it.
now I can `ssh linuxbox42.lan.homelab.tld` from a remote host over tailscale and connect to my `linuxbox42.local`, without having to install tailscale on every linux box - as long as they have avahi installed.

(yes I have heard about VLANs, thank you)

## credits
- original: https://github.com/lanrat/dns2mdns
- first fork: https://github.com/junolym/dns2mdns
