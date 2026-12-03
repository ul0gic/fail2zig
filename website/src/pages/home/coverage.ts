// Does:  Shows what fail2zig covers: the jail model and the services its built-in filters protect, grouped by class.
// Holds: Every class, product and filter name matches the filter reference, and the heading counts the filters named here.

import { html } from '@lightstart/light/html/core';

const groups = [
  { service: 'SSH', products: 'OpenSSH', filters: ['sshd'] },
  {
    service: 'Web',
    products: 'nginx and Apache',
    filters: [
      'nginx-http-auth',
      'nginx-limit-req',
      'nginx-botsearch',
      'apache-auth',
      'apache-badbots',
      'apache-overflows',
    ],
  },
  { service: 'Mail', products: 'Postfix, Dovecot and Courier', filters: ['postfix', 'dovecot', 'courier'] },
  { service: 'DNS', products: 'BIND', filters: ['named-refused'] },
  { service: 'FTP', products: 'vsftpd and ProFTPD', filters: ['vsftpd', 'proftpd'] },
  { service: 'Database', products: 'MySQL and MariaDB', filters: ['mysqld-auth'] },
  { service: 'Port scans', products: 'PortSentry 2.0.7 history', filters: ['portsentry'] },
  { service: 'Repeat offenders', products: 'Bans from your other jails', filters: ['recidive'] },
] as const;

const count = groups.reduce((total, group) => total + group.filters.length, 0);

export function coverage() {
  return html`
    <section class="section" aria-labelledby="coverage-title">
      <div class="wrap">
        <div class="section-head">
          <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>Coverage</p>
          <div>
            <h2 id="coverage-title">The jail model you know, with ${count} filters built in.</h2>
            <p class="lede">
              A jail pairs a filter with a log file or the journal, then bans an address after maxretry failures within
              findtime, for bantime.
            </p>
          </div>
        </div>
        <ul class="filter-groups" role="list">
            ${groups.map(
              ({ service, products }) => html`
                <li class="filter-group">
                  <h3>${service}</h3>
                  <p>${products}</p>
                </li>
              `,
            )}
          </ul>
          <p class="section-links">
            <a class="text-link" href="/docs/reference/filters/">Filter reference <span aria-hidden="true">→</span></a>
            <a class="text-link" href="/docs/reference/custom-rules/">Custom rule files <span aria-hidden="true">→</span></a>
            <a class="text-link" href="/integrations/">Integration guides <span aria-hidden="true">→</span></a>
          </p>
      </div>
    </section>
  `;
}
