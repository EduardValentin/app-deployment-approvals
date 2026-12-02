# Deployment approvals

This repository hosts GitHub Environment reviews for deployment requests.

## Disposable deployment pilot

The disposable pilot accepts a signed synthetic HTML page from an allowlisted GitHub Actions workflow. The verification job checks the issuer, source repository ID, workflow, branch, run and page digest. The signer workflow, source and caller workflow must all match the owner-reviewed commit pinned in this repository. Its summary shows the SHA-256 that appears in the deployment job name.

Review the verification summary and approve or reject the pending `deployment-approval-pilot` deployment. Approval starts a fresh GitHub-hosted runner. It checks GitHub’s recorded review, serves the approved page on loopback, reads it back over HTTP and compares its digest. The server and page are removed at the end of the job.

The public workflow needs read access to repository contents and Actions history. The signed release, source identity and digest are public. The pilot only accepts its fixed, data-only page format.
