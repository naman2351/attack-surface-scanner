import type { Severity } from './checks';

export type Effort = 'quick' | 'moderate' | 'project';
export type Bucket = 30 | 60 | 90;

const EFFORT: Record<string, Effort> = {
  'dns.ns.redundancy': 'moderate',
  'dns.dnssec.missing': 'moderate',
  'dns.caa.missing': 'quick',
  'email.spf.missing': 'quick',
  'email.spf.multiple': 'quick',
  'email.spf.permissive': 'quick',
  'email.spf.softfail': 'quick',
  'email.spf.no_all': 'quick',
  'email.spf.lookups': 'moderate',
  'email.dmarc.missing': 'quick',
  'email.dmarc.monitor_only': 'moderate',
  'email.dmarc.partial': 'quick',
  'email.dmarc.no_reports': 'quick',
  'email.mtasts.missing': 'moderate',
  'email.dkim.not_detected': 'quick',
  'email.dkim.weak_key': 'moderate',
  'tls.https.unavailable': 'moderate',
  'tls.http.no_redirect': 'quick',
  'tls.https.downgrade': 'moderate',
  'web.hsts.missing': 'quick',
  'web.hsts.weak': 'quick',
  'web.csp.missing': 'project',
  'web.nosniff.missing': 'quick',
  'web.framing.missing': 'quick',
  'web.cookie.no_secure': 'moderate',
  'web.cookie.no_httponly': 'moderate',
  'web.server.version_disclosure': 'quick',
  'web.cors.reflects_origin': 'moderate',
  'web.exposed.git': 'quick',
  'web.exposed.env': 'quick',
  'web.exposed.backup': 'quick',
  'web.exposed.phpinfo': 'quick',
  'web.exposed.server_status': 'quick',
  'web.exposed.ds_store': 'quick',
  'web.securitytxt.missing': 'quick',
  'assets.dangling_cname': 'quick',
  'assets.inventory': 'moderate',
  'assets.nonprod_host': 'moderate',
  'dns.domain.expiring': 'quick',
  'dns.domain.no_lock': 'quick',
  'email.mx.single': 'moderate',
  'email.mx.unresolvable': 'quick',
  'email.mx.cname': 'quick',
  'email.spf.broken_include': 'quick',
  'email.spf.ptr': 'quick',
  'email.dmarc.subdomain_none': 'quick',
  'email.tlsrpt.missing': 'quick',
  'email.mtasts.fetch_failed': 'moderate',
  'email.mtasts.not_enforcing': 'moderate',
  'email.mtasts.mx_mismatch': 'quick',
  'net.exposed_service': 'moderate',
  'net.known_vulns': 'project',
};

export const effortOf = (id: string): Effort => EFFORT[id] ?? 'moderate';

export function bucketOf(severity: Severity, effort: Effort): Bucket {
  if (severity === 'critical' || severity === 'high') return 30;
  if (severity === 'medium') return effort === 'quick' ? 30 : 60;
  if (severity === 'low') return effort === 'quick' ? 60 : 90;
  return 90;
}