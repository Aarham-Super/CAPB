# CAPB - Captcha Integration (v3)

CAPB combines Google reCAPTCHA v3 with Cloudflare Turnstile in a verification demo and web project. The project is still being developed, and we welcome constructive contributions based on verifiable information.


## CAPB SUBREDDIT  

We Just Made A Subreddit about **CAPB**. We made a Fandom and than we remembed about Reddit and Sub Reddit Than We Made **IT**  The Link is
**reddit.com/r/capb/** You can post about **CAPB** it new Updates But Read The **rules** of the subreddit if another subreddit says it capb it not if we change it we would of tell in the readme.

---
## CAPB Fandom

We are building the [CAPB Fandom wiki](https://capb.fandom.com/wiki/CAPB_Wiki). It is a work in progress maintained by a small team, so some pages may be incomplete. If you contribute, please use accurate information from the CAPB project and do not invent features or claims.

Project references: [capb.pages.dev](https://capb.pages.dev/) and [capb.is-cool.dev](https://capb.is-cool.dev/).

## Important: Read LEGAL.md

Before interacting with this repository, opening a pull request, or applying for membership, read [LEGAL.md](./LEGAL.md).

- Information included in a public pull request or membership submission may be visible to the public. Do not submit private information you do not want published.
- By submitting code or forms, you agree to follow the repository's terms and privacy notices.
- Keep discussions respectful. Abusive or profane submissions may be removed.

## Features

- **Dual verification demo:** Google reCAPTCHA v3 and Cloudflare Turnstile.
- **Cloudflare Pages support:** Includes Pages Functions for server-side verification and project endpoints.
- **Project pages:** HoverShield, EdgeGuard, and SessionAudit demonstrate different parts of the project.
- **Open source:** Fork and adapt the code under the repository's MIT license.

## Setup

1. Fork or clone this repository.
2. Create your own public and secret keys with Google reCAPTCHA and Cloudflare Turnstile.
3. Configure secret keys as environment variables/secrets in your hosting provider. **Never commit secret keys to the repository or expose them in browser code.**
4. Configure the required Cloudflare Pages bindings and variables for the functions you use, then deploy the project.

See the provider documentation for current account setup and key configuration.

## Customization and development

You may update the project name, branding, and page content for your own deployment. The main files include:

- `index.html` - homepage and verification interface.
- `functions/` - Cloudflare Pages Functions and server-side handlers.
- `HoverShield/`, `EdgeGuard/`, and `SessionAudit/` - project showcase pages.
- `legal.html` - website privacy and terms information.

## Product Hunt

Visit [CAPTCHA Both on Product Hunt](https://www.producthunt.com/products/captcha-both?embed=true&utm_source=embed&utm_medium=post_embed).

## Membership and recommendations

The repository's welcome bot may respond to bug reports and membership requests. Please read its instructions and the relevant repository documents before submitting.

### Recommendations

- Keep recommendations under the project name; do not submit them under your own name if the process requires the project name.
- Submissions that do not follow the repository's stated rules may be declined.

### Applying for membership

To apply to become a CAPB maintainer:

1. Complete `MEMBERSHIP_FORM/MEMBERSHIP_FORM.md` and follow its file-naming instructions.
2. Provide the contact information required by the form. Remember that pull request attachments and details may be public.
3. Pin the form attachment to your pull request if requested by the membership instructions.

Membership is free. Review times may vary from a few days to several weeks.

_Last updated: 10 December 2026._

---

## License

The project uses two licenses: software source code is under the GNU Affero General Public License v3.0 (`LICENSE`), and written and visual content is under the Creative Commons Attribution-ShareAlike 4.0 International License (`LICENSE-CONTENT.md`). See each file for its full terms and scope.
