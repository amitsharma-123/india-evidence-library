# India Evidence Library

An independent research index for Indian law, Aadhaar, government notices, parliamentary material, court resources and public data. It is not a government website. No Aadhaar account or identity information is required.

## Coverage

The opening edition contains 409 records including the 226 supplied Aadhaar entries and ten dated additions. Its separate directory references 3,254 distinct gov.in and nic.in addresses that appeared in the [NIC Integrated Government Online Directory](https://igod.gov.in/site_map). A listing identifies a website. It does not certify availability, legal status or the accuracy of every page. Several records can refer to the same catalogue. Check the original notification, amendment history, commencement date and issuing authority.

## Hosting

The repository uses GitHub Pages with GitHub Actions as its publishing source. The publishing workflow expects the default branch to be called main. It runs on pushes to main, by manual dispatch and daily at 01:30 UTC (07:00 India time). GitHub can delay scheduled runs. Repository settings must allow Actions and Pages deployments, and the workflow needs permission to commit updates.json. Configure Pages to use GitHub Actions before the first deployment. The workflow publishes only the generated public folder.

## How the update works

The job reads selected public source lists, including UIDAI, PIB, India Code, Parliament, the Supreme Court, Delhi Police, TRAI and NIC. It checks three state or union territory directory pages in rotation. It does not scan all 3,254 websites. It stores metadata and source links instead of republishing the target documents. Link discovery is automatic, with no guarantee of substantive accuracy. The Updates view reports new items, failed sources and last successful observations. A failed check retains older entries. Only the last 90 daily check summaries appear in the data file. Some portals render exclusively with scripts or challenge automated access. Their checks can fail until a compatible public feed exists.

## Local use

With Node.js 24, run `node update.mjs --test` for offline tests, `node update.mjs --build` to render from the saved data without networking, or `node update.mjs` to fetch the scheduled sources and rebuild. Open public/index.html. No package installation, credentials or paid API are needed to build. GitHub handles its own short-lived publishing credential.

## Privacy and reuse

Search and ranking run locally. Preferences and bookmarks stay in the browser. Opening an external source sends a request to the publisher. Optional external search sends the entered terms to Google. Never enter identity numbers or one-time codes.

The original application code in this repository is provided under the MIT licence. Government publications, logos, linked works and contributor-supplied catalogue content remain subject to their respective terms. The licence does not confer government endorsement. The website uses an original line drawing of the Parliament building.
