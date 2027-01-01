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

    /// Where traffic to `ip` goes now; `None` for the tunnel itself.
    pub fn egress(&self, ip: IpAddr) -> Result<Option<Egress>> {
        Ok(match self.backend.egress(ip)? {
            Egress::Dev(dev) if dev == self.dev => None,
            other => Some(other),
        })
    }
}
