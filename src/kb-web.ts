export const KB_WEB: Record<string, { title: string; risk: string; fix: string }> = {
  'tls.https.unavailable': {
    title: `No working HTTPS`,
    risk: `Visitors cannot reach the site securely. Browsers show warnings, and anything sent to it, including logins, can be read on the way.`,
    fix: `Install a valid certificate (free ones come from Let's Encrypt, and Cloudflare provides one automatically) and make sure the site answers on port 443. Also check for an expired or mismatched certificate.`,
  },
  'tls.http.no_redirect': {
    title: `HTTP does not redirect to HTTPS`,
    risk: `Visitors who type the plain address stay on an unencrypted connection, where traffic can be read or altered.`,
    fix: `Redirect all HTTP requests to HTTPS at your host or CDN. In Cloudflare, turn on Always Use HTTPS under SSL/TLS > Edge Certificates.`,
  },
  'tls.https.downgrade': {
    title: `HTTPS request ends up on plain HTTP`,
    risk: `A secure connection is bounced back to an insecure one, which defeats the encryption.`,
    fix: `Remove any redirect rules that send HTTPS visitors to http:// addresses, and update the site's configured base URL to use https.`,
  },
  'web.homepage.blocked': {
    title: `Homepage could not be read for header checks`,
    risk: `The site answered with an error, often from bot protection or a firewall, so the website header checks were skipped. This is not a finding against you.`,
    fix: `No action needed unless you expected the page to load. Scan again later, or open the site in a normal browser to confirm it works.`,
  },
  'web.hsts.missing': {
    title: `HTTPS is not enforced with HSTS`,
    risk: `Without HSTS, browsers can be tricked into using plain HTTP on first contact, which lets an attacker on the same network read or alter traffic.`,
    fix: `Add the response header Strict-Transport-Security: max-age=31536000; includeSubDomains. Only add includeSubDomains once every subdomain works over HTTPS. In Cloudflare: SSL/TLS > Edge Certificates > HTTP Strict Transport Security.`,
  },
  'web.hsts.weak': {
    title: `HSTS lifetime is too short`,
    risk: `A short max-age makes the protection expire quickly, so visitors are exposed again soon after their last visit.`,
    fix: `Raise max-age to at least 15552000 (6 months), ideally 31536000 (1 year).`,
  },
  'web.csp.missing': {
    title: `No Content-Security-Policy header`,
    risk: `A CSP limits which scripts can run on your pages. Without one, a single injected script can steal data or skim payment details.`,
    fix: `Start with a report-only policy such as: Content-Security-Policy-Report-Only: default-src 'self'. Review what would break, then enforce it. Most hosts and CDNs let you add headers in their settings.`,
  },
  'web.nosniff.missing': {
    title: `Missing X-Content-Type-Options`,
    risk: `Browsers may guess a file's type and run something that was meant to be harmless as a script.`,
    fix: `Add the response header X-Content-Type-Options: nosniff.`,
  },
  'web.framing.missing': {
    title: `Pages can be embedded in other sites (clickjacking)`,
    risk: `Another site can load your pages in a hidden frame and trick visitors into clicking buttons they cannot see.`,
    fix: `Add Content-Security-Policy: frame-ancestors 'self' (preferred), or X-Frame-Options: SAMEORIGIN.`,
  },
  'web.cookie.no_secure': {
    title: `Cookies sent without the Secure flag`,
    risk: `These cookies can travel over plain HTTP, where anyone on the network can read them. That includes session cookies that grant access to accounts.`,
    fix: `Set the Secure attribute on every cookie. In most frameworks this is a single setting, such as cookie secure: true.`,
  },
  'web.cookie.no_httponly': {
    title: `Cookies readable by page scripts (no HttpOnly)`,
    risk: `If an attacker manages to inject a script into a page, it can read these cookies. This matters most for session cookies.`,
    fix: `Set HttpOnly on session and login cookies. Cookies that scripts genuinely need, such as some analytics cookies, can stay as they are.`,
  },
  'web.server.version_disclosure': {
    title: `Server reveals software versions`,
    risk: `Version numbers tell attackers exactly which known vulnerabilities to try.`,
    fix: `Hide or genericize the Server and X-Powered-By headers in your web server or CDN settings, and keep the software updated.`,
  },
  'web.cors.reflects_origin': {
    title: `CORS allows any website to read responses`,
    risk: `The server echoes back whatever Origin it is sent. If credentials are also allowed, any website a logged-in user visits could read their private data from yours.`,
    fix: `Allow only a fixed list of trusted origins instead of reflecting the request. Never combine reflected origins with Access-Control-Allow-Credentials: true.`,
  },
  'web.exposed.git': {
    title: `Git repository is publicly readable`,
    risk: `Anyone can download your source code and its history, which often contains passwords, API keys and customer data.`,
    fix: `Block access to the .git folder at the web server, or remove it from the live site. Then treat every secret that was ever committed as compromised and rotate it.`,
  },
  'web.exposed.env': {
    title: `Environment file is publicly readable`,
    risk: `A .env file usually holds database passwords and API keys. Anyone who can read it can use those credentials.`,
    fix: `Move the file outside the public web folder or deny access to it, then rotate every secret it contained immediately.`,
  },
  'web.exposed.backup': {
    title: `Backup or database dump is publicly downloadable`,
    risk: `Backups contain the full contents of your site or database, which can include customer records and credentials.`,
    fix: `Delete the file from the live site, store backups outside the web folder, and rotate any credentials it contained. Check your access logs for earlier downloads.`,
  },
  'web.exposed.phpinfo': {
    title: `phpinfo page is publicly visible`,
    risk: `It reveals server paths, software versions and settings that help an attacker plan an attack.`,
    fix: `Delete the phpinfo file from the live site.`,
  },
  'web.exposed.server_status': {
    title: `Apache status page is publicly visible`,
    risk: `It exposes live request details, internal addresses and traffic patterns.`,
    fix: `Restrict /server-status to localhost or trusted addresses, or disable mod_status.`,
  },
  'web.exposed.ds_store': {
    title: `macOS .DS_Store file is publicly readable`,
    risk: `It lists the names of files and folders in the directory, which can reveal hidden or sensitive paths.`,
    fix: `Delete .DS_Store files from the live site and exclude them from deployments.`,
  },
  'web.securitytxt.missing': {
    title: `No security.txt contact`,
    risk: `Researchers who find a problem have no obvious way to tell you, so it may go public or unreported instead.`,
    fix: `Publish a file at /.well-known/security.txt with at least a Contact line, for example Contact: mailto:security@yourdomain.com, plus an Expires date in the future. securitytxt.org has a generator.`,
  },
};