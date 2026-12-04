export const KB: Record<string, { title: string; risk: string; fix: string }> = {
  'dns.ns.redundancy': {
    title: `Fewer than two nameservers`,
    risk: `If your only nameserver goes down, your website and email disappear from the internet until it returns.`,
    fix: `Add at least two nameservers on different networks. Managed DNS providers such as Cloudflare or Route 53 do this by default.`,
  },
  'dns.dnssec.missing': {
    title: `DNSSEC is not enabled`,
    risk: `Without DNSSEC, an attacker who can tamper with DNS answers could silently send your customers to a fake site.`,
    fix: `Turn on DNSSEC at your DNS host, then add the DS record it shows you at your domain registrar. Cloudflare has a one-click toggle.`,
  },
  'dns.caa.missing': {
    title: `No CAA record restricting certificate issuers`,
    risk: `Any certificate authority may issue certificates for your domain, which widens the chance of a mis-issued or fraudulent certificate.`,
    fix: `Add a CAA record naming only the CA you use, such as: 0 issue letsencrypt.org (your DNS host may ask for the flag, tag and value separately).`,
  },
  'email.spf.missing': {
    title: `No SPF record`,
    risk: `Anyone can send email that appears to come from your domain, and receiving servers cannot tell the difference. Fake invoices and CEO-fraud emails are the usual result.`,
    fix: `Publish one TXT record on your domain. Google Workspace: v=spf1 include:_spf.google.com ~all. Microsoft 365: v=spf1 include:spf.protection.outlook.com -all. Domain sends no email: v=spf1 -all.`,
  },
  'email.spf.multiple': {
    title: `More than one SPF record`,
    risk: `Receivers treat multiple SPF records as an error, so your SPF protection effectively stops working.`,
    fix: `Merge all SPF records into a single TXT record that starts with v=spf1.`,
  },
  'email.spf.permissive': {
    title: `SPF allows any sender`,
    risk: `A record ending in +all or ?all tells receivers that any server may send as you, which defeats the purpose of SPF.`,
    fix: `End the record with ~all, or -all once you are sure every legitimate sender is listed.`,
  },
  'email.spf.softfail': {
    title: `SPF uses soft fail (~all)`,
    risk: `Soft fail is fine while you are still discovering senders, but it is a weaker signal to receivers than a hard fail.`,
    fix: `Once DMARC is enforced and all legitimate senders are listed, change ~all to -all.`,
  },
  'email.spf.no_all': {
    title: `SPF record has no closing all rule`,
    risk: `Without a final rule, receivers do not know how to treat unlisted senders, so spoofed mail may be accepted.`,
    fix: `Add ~all (or -all) at the end of the SPF record.`,
  },
  'email.spf.lookups': {
    title: `SPF needs more than 10 DNS lookups`,
    risk: `Receivers stop evaluating SPF after 10 lookups and treat it as a failure, so legitimate email can land in spam or be rejected.`,
    fix: `Remove includes for services you no longer use. If you still exceed the limit, use an SPF flattening service or move some senders to a subdomain.`,
  },
  'email.dmarc.missing': {
    title: `No DMARC policy`,
    risk: `DMARC is what tells receivers to reject spoofed email. Without it, attackers can impersonate your domain to customers and staff, and you will not see it happening.`,
    fix: `Add a TXT record at _dmarc.yourdomain.com with: v=DMARC1; p=none; rua=mailto:dmarc-reports@yourdomain.com. Review the reports for a few weeks, then move to p=quarantine and finally p=reject.`,
  },
  'email.dmarc.monitor_only': {
    title: `DMARC is in monitor-only mode (p=none)`,
    risk: `You can see spoofing attempts but nothing stops them. Spoofed emails are still delivered.`,
    fix: `After confirming your legitimate senders pass in the reports, change p=none to p=quarantine, then p=reject.`,
  },
  'email.dmarc.partial': {
    title: `DMARC applies to only part of your mail`,
    risk: `A pct value below 100 means a share of spoofed messages bypasses your policy.`,
    fix: `Raise pct to 100 (or remove it) once you are confident in the policy.`,
  },
  'email.dmarc.no_reports': {
    title: `DMARC has no reporting address`,
    risk: `Without reports you cannot see who is sending as your domain or whether your own services are failing authentication.`,
    fix: `Add rua=mailto:dmarc-reports@yourdomain.com to the DMARC record, or use a free DMARC report monitoring service.`,
  },
  'email.mtasts.missing': {
    title: `No MTA-STS policy`,
    risk: `Mail sent to you can be downgraded to unencrypted delivery by an attacker on the network path.`,
    fix: `Publish a TXT record at _mta-sts.yourdomain.com (v=STSv1; id=<timestamp>) and host a policy file at https://mta-sts.yourdomain.com/.well-known/mta-sts.txt. Start in testing mode before enforcing.`,
  },
  'email.dkim.not_detected': {
    title: `No DKIM key found at common selectors`,
    risk: `Without DKIM signing, your email is easier to forge and more likely to be flagged as spam. This check only tries common selector names, so a missing result is not proof that DKIM is off.`,
    fix: `Enable DKIM signing in your email provider's admin console (Google Workspace: Apps > Gmail > Authenticate email; Microsoft 365: Defender portal > DKIM), then publish the record it gives you.`,
  },
  'email.dkim.weak_key': {
    title: `DKIM key looks too short`,
    risk: `Short keys (1024-bit or less) are easier to crack, which would let an attacker sign forged email as your domain.`,
    fix: `Generate a 2048-bit DKIM key in your mail provider, publish it under a new selector, then retire the old one.`,
  },
};