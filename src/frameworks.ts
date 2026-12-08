export interface Safeguard {
  title: string;
  ig: 1 | 2 | 3;
}

export const CIS: Record<string, Safeguard> = {
  '3.6': { title: `Encrypt Data on End-User Devices`, ig: 1 },
  '4.1': { title: `Establish and Maintain a Secure Configuration Process`, ig: 1 },
  '5.2': { title: `Use Unique Passwords`, ig: 1 },
  '5.3': { title: `Disable Dormant Accounts`, ig: 1 },
  '5.4': { title: `Restrict Administrator Privileges to Dedicated Administrator Accounts`, ig: 1 },
  '6.2': { title: `Establish an Access Revoking Process`, ig: 1 },
  '6.3': { title: `Require MFA for Externally-Exposed Applications`, ig: 1 },
  '6.4': { title: `Require MFA for Remote Network Access`, ig: 1 },
  '6.5': { title: `Require MFA for Administrative Access`, ig: 1 },
  '7.3': { title: `Perform Automated Operating System Patch Management`, ig: 1 },
  '7.4': { title: `Perform Automated Application Patch Management`, ig: 1 },
  '10.1': { title: `Deploy and Maintain Anti-Malware Software`, ig: 1 },
  '10.2': { title: `Configure Automatic Anti-Malware Signature Updates`, ig: 1 },
  '11.1': { title: `Establish and Maintain a Data Recovery Process`, ig: 1 },
  '11.2': { title: `Perform Automated Backups`, ig: 1 },
  '11.4': { title: `Establish and Maintain an Isolated Instance of Recovery Data`, ig: 1 },
  '14.1': { title: `Establish and Maintain a Security Awareness Program`, ig: 1 },
  '14.2': { title: `Train Workforce Members to Recognize Social Engineering Attacks`, ig: 1 },
  '17.1': { title: `Designate Personnel to Manage Incident Handling`, ig: 1 },
  '17.2': { title: `Establish and Maintain Contact Information for Reporting Security Incidents`, ig: 1 },
};

export const EXTERNAL_CONTROLS: { cis: string; ids: string[] }[] = [
  {
    cis: '4.1',
    ids: [
      'web.exposed.git',
      'web.exposed.env',
      'web.exposed.backup',
      'web.exposed.phpinfo',
      'web.exposed.server_status',
      'web.exposed.ds_store',
    ],
  },
];

export const FRAMEWORK_NOTE = `Mapped to the CIS Critical Security Controls v8.1, Implementation Group 1 (IG1), the foundational set of safeguards. Safeguard names are shortened from the official list. Email and HTTPS findings relate to safeguards outside IG1 and are not mapped yet. Status comes from the scan and from your own answers, so treat it as a starting point, not an audit.`;

export const REGULATORY_NOTES: { title: string; text: string }[] = [
  {
    title: `India: Digital Personal Data Protection (DPDP) Act and Rules`,
    text: `The DPDP Rules were notified in November 2025, and most operational duties, including reasonable security safeguards and personal data breach reporting, apply after an 18-month transition, from about May 2027. Businesses that handle personal data are expected to use measures such as encryption or masking, access controls, and logging. A breach must be reported to the Data Protection Board without delay, followed by a detailed report within 72 hours. This report does not assess whether the law applies to your business.`,
  },
  {
    title: `India: CERT-In directions (April 2022)`,
    text: `CERT-In directions require covered organisations to report listed cyber incidents within 6 hours of noticing them, and to keep logs of their IT systems for a rolling 180 days within India. Whether and how these apply to a particular business depends on its size and activities.`,
  },
  {
    title: `Not legal advice`,
    text: `These notes are general information only. Ask a qualified legal or compliance adviser what applies to your business.`,
  },
];