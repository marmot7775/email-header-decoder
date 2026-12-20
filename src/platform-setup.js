// platform-setup.js: what each sending service calls the setting that
// fixes alignment, in the service's own words. Every entry was read
// from the vendor's own documentation on 2026-12-20; docs/sentences.md
// lists the page for each (SETUP_SOURCES in scripts/sentences.js). dkim is the name of the setting that signs
// with the customer's domain, and where is the path to it as the vendor
// writes it. rp says how the hidden return address is set:
//   same     the domain setup covers it, nothing more to do
//   separate its own setting, named in term (where, when the docs say)
//   support  the vendor's support team turns it on
//   addon    only with a paid extra, named in term
//   none     the vendor's docs offer no such setting
// A service with no entry gets the generic fix. Unnamed beats guessed.
(function (root) {
  'use strict';
  const HA = (root.HA = root.HA || {});
  const SETUP = {
    'SendGrid': { dkim: 'Domain Authentication', where: 'Settings, then Sender Authentication', rp: { kind: 'same' } },
    'Amazon SES': { dkim: 'Easy DKIM', where: 'Configuration, then Identities, on the Authentication tab of the domain', rp: { kind: 'separate', term: 'custom MAIL FROM domain', where: 'the same domain page' } },
    'Mailchimp': { dkim: 'Email domain authentication', where: 'Account & billing, on the Domains tab', rp: null },
    'Mandrill': { dkim: 'DKIM settings', where: 'Settings, then Domains', rp: { kind: 'separate', term: 'Tracking & Return Path Domains' } },
    'HubSpot': { dkim: 'email sending domain', where: 'Settings, then Content, then Domains & URLs, on the Email Sending tab', rp: { kind: 'addon', term: 'a dedicated IP or the transactional email add-on' } },
    'Klaviyo': { dkim: 'branded sending domain', where: 'Settings, then Domains', rp: { kind: 'same' } },
    'Constant Contact': { dkim: 'self-authentication', where: 'Settings, on the Advanced settings tab', rp: { kind: 'none' } },
    'Marketo': { dkim: 'Custom DKIM Signature', where: 'Admin, then Email, on the SPF/DKIM tab', rp: { kind: 'support', term: 'Branded Return Path' } },
    'Postmark': { dkim: 'DKIM', where: 'Sender Signatures, under DNS Settings for the domain', rp: { kind: 'separate', term: 'custom Return-Path', where: 'the same DNS Settings page' } },
    'Mailjet': { dkim: 'SPF/DKIM Authentication', where: 'Account, then Domains & Sender addresses', rp: { kind: 'support', term: 'custom Return-Path' } },
    'Campaign Monitor': { dkim: 'Sending domains', where: 'Account settings', rp: null },
    'Customer.io': { dkim: 'Domain authentication', where: 'Settings, then Workspace Settings, then Email', rp: { kind: 'same' } },
    'Zendesk': { dkim: 'Custom domain for DKIM', where: 'Admin Center, then Channels, then Talk and email, then Email', rp: null },
    'Intercom': { dkim: 'Authenticate your domain', where: 'Settings, then Channels, then Email, then Domains & addresses', rp: { kind: 'same' } },
    'Microsoft 365': { dkim: 'Sign messages for this domain with DKIM signatures', where: 'the Defender portal, under Email authentication settings, on the DKIM tab', rp: null },
    'Google Workspace': { dkim: 'Authenticate email', where: 'the Google Admin console, under Apps, then Google Workspace, then Gmail', rp: null },
    'ActiveCampaign': { dkim: 'Sending Domain', where: 'Settings, then Advanced', rp: { kind: 'same' } },
  };
  HA.platformSetup = { SETUP, of: (name) => (Object.prototype.hasOwnProperty.call(SETUP, name) ? SETUP[name] : null) };
  if (typeof module !== 'undefined' && module.exports) module.exports = HA.platformSetup;
})(typeof globalThis !== 'undefined' ? globalThis : this);
