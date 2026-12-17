export const KB_WIDE: Record<string, { title: string; risk: string; fix: string }> = {
  'assets.dangling_cname': {
    title: `Subdomain points to a name that does not exist`,
    risk: `Attackers can register the missing target, such as a deleted cloud app or storage bucket, and then serve their own content from your subdomain. That can be used for phishing or to steal cookies.`,
    fix: `Delete the DNS record if the service is no longer used, or recreate the resource it points to. Then review your other records for the same provider.`,
  },
  'assets.inventory': {
    title: `Subdomains found in certificate logs`,
    risk: `Every public subdomain is part of your attack surface, and forgotten ones are often the least maintained.`,
    fix: `Go through the list and delete DNS records for anything you no longer use. Make sure everything that stays is kept up to date.`,
  },
  'assets.nonprod_host': {
    title: `Test or admin style hostnames are publicly reachable`,
    risk: `Staging, admin and internal tools are often less protected than production and can expose unfinished code or data.`,
    fix: `Restrict them to your office network or a VPN, or put them behind single sign-on. Remove the public DNS record if they are not needed.`,
  },
  'assets.source_unavailable': {
    title: `Certificate log lookup was unavailable`,
    risk: `The data source did not answer, so the list of subdomains is incomplete. This is not a finding about your domain.`,
    fix: `No action needed. Run the scan again later.`,
  },
  'dns.domain.expiring': {
    title: `Domain registration expires soon`,
    risk: `If the registration lapses, your website and email stop working and someone else may be able to register the name and receive mail meant for you.`,
    fix: `Renew the domain at your registrar now, and turn on auto-renew with a payment method that will not expire.`,
  },
  'dns.domain.no_lock': {
    title: `Domain is not locked against transfer`,
    risk: `Without a registrar lock, a hijacked registrar account or a convincing phone call can move your domain away more easily.`,
    fix: `Turn on the registrar lock, often called transfer lock, in your registrar's settings, and protect that account with multi-factor authentication.`,
  },
  'dns.rdap_unavailable': {
    title: `Registration data was not available`,
    risk: `Some domain endings do not publish registration data this way, or the lookup service did not answer. Expiry and lock status could not be checked.`,
    fix: `Check the expiry date and lock status in your registrar's dashboard.`,
  },
  'email.mx.single': {
    title: `Only one mail server is listed`,
    risk: `If that server goes down, incoming mail is delayed or bounces.`,
    fix: `Add a second MX record pointing to a backup mail server, or confirm that your mail provider's single hostname is already redundant.`,
  },
  'email.mx.unresolvable': {
    title: `A mail server hostname has no address`,
    risk: `Senders cannot deliver mail to that server, so some messages may be delayed or lost.`,
    fix: `Fix or remove the MX record, or add the missing address record for that hostname.`,
  },
  'email.mx.cname': {
    title: `A mail server name is an alias`,
    risk: `Mail standards do not allow an MX record to point to an alias (CNAME). Some senders will fail to deliver.`,
    fix: `Point the MX record at the real hostname that has an address record.`,
  },
  'email.spf.broken_include': {
    title: `SPF includes a domain that has no SPF record`,
    risk: `Receivers treat an SPF record that points to a missing policy as an error, so SPF stops protecting your domain.`,
    fix: `Remove the include or correct the domain name in it.`,
  },
  'email.spf.ptr': {
    title: `SPF uses the discouraged ptr mechanism`,
    risk: `It is slow and unreliable, the SPF standard advises against it, and some receivers ignore it.`,
    fix: `Replace ptr with explicit ip4, ip6 or include entries.`,
  },
  'email.dmarc.subdomain_none': {
    title: `DMARC protects the main domain but not subdomains`,
    risk: `Attackers can spoof addresses such as billing.yourdomain.com even though the main domain is protected.`,
    fix: `Remove the sp tag, or set sp=reject (or quarantine), once any subdomains that send mail are covered by SPF and DKIM.`,
  },
  'email.tlsrpt.missing': {
    title: `No TLS reporting address`,
    risk: `You will not be told when mail sent to you fails to use encryption.`,
    fix: `Add a TXT record at _smtp._tls.yourdomain.com with: v=TLSRPTv1; rua=mailto:tls-reports@yourdomain.com`,
  },
  'email.mtasts.fetch_failed': {
    title: `MTA-STS is announced but the policy file cannot be read`,
    risk: `Senders that cannot fetch the policy ignore MTA-STS, so the protection does nothing.`,
    fix: `Host the policy at https://mta-sts.yourdomain.com/.well-known/mta-sts.txt with a valid certificate, and make sure the hostname has an address record.`,
  },
  'email.mtasts.not_enforcing': {
    title: `MTA-STS is not enforcing`,
    risk: `In testing or none mode, senders still deliver mail without encryption when a secure connection fails.`,
    fix: `After reviewing the reports, change mode to enforce in the policy file and set max_age to at least a week.`,
  },
  'email.mtasts.mx_mismatch': {
    title: `MTA-STS policy does not list your real mail servers`,
    risk: `In enforce mode, senders will refuse to deliver mail to any server the policy does not list.`,
    fix: `Update the mx lines in the policy file so they match your MX records exactly.`,
  },
  'net.exposed_service': {
    title: `A risky service appears to be reachable from the internet`,
    risk: `Remote desktop, file sharing and database services are heavily targeted by attackers and should not be open to the whole internet. This comes from Shodan's weekly scan data, so confirm it before acting.`,
    fix: `Close the port at your firewall or cloud security group, and put remote access behind a VPN with multi-factor authentication.`,
  },
  'net.known_vulns': {
    title: `Software on this address matches known vulnerabilities`,
    risk: `Public databases link this address to software with known flaws. The data can be out of date and is based on version banners, so some entries may not apply.`,
    fix: `Check each listed CVE against the software you actually run, apply the vendor patches, and shut down services you do not need.`,
  },
  'net.source_unavailable': {
    title: `Exposure data was unavailable`,
    risk: `The data source did not answer, so open services and known vulnerabilities could not be checked. This is not a finding about your domain.`,
    fix: `No action needed. Run the scan again later.`,
  },
};