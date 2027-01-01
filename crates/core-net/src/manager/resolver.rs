//! Name servers while the tunnel is up.

use super::*;

impl<B: Backend> NetManager<B> {
    pub(super) fn apply_dns(&mut self, dns: &DnsConfig, full: bool) -> Result<()> {
        if dns.servers.is_empty() {
            return self.revert_dns();
        }
        let backup = match self.journal.entries.dns.clone() {
            Some(backup) if self.backend.dns_intact(&backup) => backup,
            // First use, or another program rewrote DNS: that is the new original.
            _ => {
                let backup = self.backend.dns_backup(&self.dev)?;
                self.journal.entries.dns = Some(backup.clone());
                self.journal.save()?;
                backup
            }
        };
        self.backend.dns_apply(&backup, dns, full).context("cannot apply DNS settings")
    }

    pub(super) fn revert_dns(&mut self) -> Result<()> {
        if let Some(backup) = self.journal.entries.dns.clone() {
            self.backend.dns_revert(&backup).context("cannot restore DNS settings")?;
            self.journal.entries.dns = None;
        }
        Ok(())
    }

    /// Every DNS server in use, with where its queries go; `None` for the tunnel.
    pub fn dns_egress(&self) -> Result<Vec<(IpAddr, Option<Egress>)>> {
        let egress = |server: crate::DnsServer| {
            let way = match server.link {
                Some(dev) => (dev != self.dev).then_some(Egress::Dev(dev)),
                None => self.egress(server.address)?,
            };
            Ok((server.address, way))
        };
        self.backend.dns_servers().into_iter().map(egress).collect()
    }

    /// Whether traffic to `ip` is meant to be refused when no tunnel takes it.
    pub fn refuses(&self, ip: IpAddr) -> bool {
        self.journal.entries.tunnel.iter().any(|r| r.target == Target::Unreachable && r.dest.contains(&ip))
    }

    /// Whether the packet filter is not what traffic held or tunneled needs. The
    /// routes alone say nothing about the local network, or about a program that
    /// chooses the network card itself.
    pub fn filter_missing(&self) -> Result<bool> {
        Ok(self.firewall()?.is_some() && (self.installed.is_none() || !self.backend.firewall_intact()))
    }

    /// The networks that are to stay outside the VPN, with where traffic to
    /// them goes instead of there.
    pub fn excluded_astray(&self) -> Result<Vec<(IpNet, String, Option<Egress>)>> {
        let mut astray = Vec::new();
        for route in &self.journal.entries.tunnel {
            let Target::Dev { dev, .. } = &route.target else { continue };
            if *dev == self.dev {
                continue;
            }
            let address = route.dest.network();
            // A route of the server's to a part of it wins there, as meant.
            let inside = |r: &Route| r.dest.prefix_len() > route.dest.prefix_len() && r.dest.contains(&address);
            if self.journal.entries.tunnel.iter().any(inside) {
                continue;
            }
            let way = self.egress(address)?;
            if way != Some(Egress::Dev(dev.clone())) {
                astray.push((route.dest, dev.clone(), way));
            }
        }
        Ok(astray)
    }

    /// Where traffic to `ip` goes now; `None` for the tunnel itself.
    pub fn egress(&self, ip: IpAddr) -> Result<Option<Egress>> {
        Ok(match self.backend.egress(ip)? {
            Egress::Dev(dev) if dev == self.dev => None,
            other => Some(other),
        })
    }
}
