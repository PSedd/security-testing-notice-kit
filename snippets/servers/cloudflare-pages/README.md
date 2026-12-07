# Cloudflare Pages

<!-- Written in 2026 by Peter Seddon. Public domain (CC0 1.0). SPDX-License-Identifier: CC0-1.0 -->

For a static site deployed to Cloudflare Pages from a Git repository. This is
the setup the project site (projectporchlight.net) uses.

1. Put `404.html` at the top of the folder you deploy. Without it, Pages can
   return your homepage with 200 OK when a proof file is missing, which
   breaks the check.
2. Put `_headers` (from this folder) in the same folder.
3. Connect the repository to a Pages project. Choose **None** for the
   framework preset and leave the build command blank. For the build output
   directory, use the folder that holds `404.html` and `_headers`.
4. Add your domain to the project. Use a 301 Redirect Rule for any other
   hostnames so they point to the one that serves security.txt and the check.
5. Check a missing file and the check directory itself
   (`/.well-known/security-testing/`). Both should return 404 without a
   redirect and carry the Security-Testing header.

**Caching:** Pages kept serving a removed proof for 30+ minutes in the
project's testing; purges and a redeploy didn't clear it. Removing a proof
may not take effect at once. An engagement ends by its agreement, not by the
file.

Tested by the project on Cloudflare Pages. It can't be run in the kit's
container tests.
